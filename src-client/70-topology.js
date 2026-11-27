/* Target topology */
/* Engagement-scoped target topology for the Assets tab. The model builder and layered
   layout are pure functions exposed on RT.topologyModel so the host can test them without
   a DOM. The component renders a plain SVG with no external dependencies, keeps the
   height bounded, and never edits global CSS. */

var TOPO_MAX_NODES = 120;
var TOPO_MAX_EDGES = 200;
var TOPO_MAX_CHILDREN = 40;
var TOPO_NODE_W = 216;
var TOPO_NODE_H = 96;
var TOPO_NODE_GAP = 24;
var TOPO_CLUSTER_GAP = 30;
var TOPO_PAD = 28;
var TOPO_GRID = 8;
var TOPO_CORNER_R = 6;
var TOPO_CLUSTER_HEAD = 24;
var TOPO_MIN_K = 0.16;
var TOPO_MAX_K = 3.2;
var TOPO_FIT_MIN_K = 0.5;
var TOPO_MINIMAP_W = 140;
var TOPO_MINIMAP_H = 84;
var TOPO_MINIMAP_NODES = 14;

var TOPO_EDGE_KINDS = [
  'spawns',
  'yields',
  'derived_from',
  'proves',
  'parent',
  'hosts',
  'runs_on',
  'identifies'
];

var TOPO_TYPE_ORDER = ['engagement', 'target', 'goal', 'intent', 'fact', 'asset', 'service', 'finding'];

var TOPO_TYPE_PRIORITY = {
  engagement: 0,
  asset: 1,
  finding: 2,
  goal: 3,
  intent: 4,
  fact: 5,
  target: 6,
  service: 7
};

var TOPO_TYPE_LABEL = {
  engagement: 'Engagement',
  target: 'Target',
  goal: 'Goal',
  intent: 'Intent',
  fact: 'Fact',
  asset: 'Asset',
  service: 'Service',
  finding: 'Finding'
};

var TOPO_EDGE_LABEL = {
  spawns: 'spawns',
  yields: 'yields',
  derived_from: 'derived from',
  proves: 'proves',
  parent: 'parent',
  hosts: 'hosts',
  runs_on: 'runs on',
  identifies: 'identifies'
};

var TOPO_SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

var TOPO_SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

var TOPO_SEV_TOKEN = {
  critical: 'var(--dsw-alias-state-error-primary, var(--rt-critical, currentColor))',
  high: 'var(--dsw-alias-state-warn-primary, var(--rt-high, currentColor))',
  medium: 'var(--dsw-alias-state-warn-secondary, var(--rt-medium, currentColor))',
  low: 'var(--dsw-alias-link, var(--rt-low, currentColor))',
  info: 'var(--dsw-alias-label-tertiary, currentColor)'
};

var TOPO_SEV_WEIGHT = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

var TOPO_TYPE_COLOR = {
  engagement: 'var(--rt-accent, var(--dsw-alias-state-business-primary, currentColor))',
  target: 'var(--rt-accent, var(--dsw-alias-state-business-primary, currentColor))',
  goal: 'var(--rt-goal, var(--dsw-alias-state-business-primary, currentColor))',
  intent: 'var(--rt-intent, var(--dsw-alias-state-business-primary, currentColor))',
  fact: 'var(--rt-fact, var(--dsw-alias-state-success-primary, currentColor))',
  asset: 'var(--rt-asset, var(--dsw-alias-state-warn-primary, currentColor))',
  service: 'var(--dsw-alias-state-success-primary, var(--rt-fact, currentColor))',
  finding: 'var(--dsw-alias-state-error-primary, var(--rt-finding, currentColor))'
};

var TOPO_STATUS_COLOR = {
  verified: 'var(--dsw-alias-state-success-primary, currentColor)',
  exploited: 'var(--dsw-alias-state-success-primary, currentColor)',
  reported: 'var(--dsw-alias-state-business-primary, currentColor)',
  discovered: 'var(--dsw-alias-label-tertiary, currentColor)',
  observed: 'var(--dsw-alias-label-tertiary, currentColor)',
  open: 'var(--dsw-alias-label-tertiary, currentColor)',
  running: 'var(--dsw-alias-state-warn-primary, currentColor)',
  pending: 'var(--dsw-alias-state-warn-primary, currentColor)',
  failed: 'var(--dsw-alias-state-error-primary, currentColor)',
  denied: 'var(--dsw-alias-state-error-primary, currentColor)'
};

var TOPO_EDGE_STYLE = {
  spawns: { color: 'var(--dsw-alias-label-tertiary, currentColor)', width: 1.4, dash: '6 5', arrow: false },
  yields: { color: 'var(--dsw-alias-label-secondary, currentColor)', width: 1.7, dash: '', arrow: true },
  derived_from: { color: 'var(--dsw-alias-label-tertiary, currentColor)', width: 1.4, dash: '2 4', arrow: true },
  proves: { color: 'var(--rt-accent, var(--dsw-alias-state-business-primary, currentColor))', width: 2.4, dash: '', arrow: true },
  parent: { color: 'var(--dsw-alias-border-l3, currentColor)', width: 1, dash: '', arrow: false },
  hosts: { color: 'var(--dsw-alias-state-success-primary, currentColor)', width: 1.5, dash: '5 4', arrow: true },
  runs_on: { color: 'var(--dsw-alias-state-warn-primary, currentColor)', width: 1.7, dash: '3 3', arrow: true },
  identifies: { color: 'var(--dsw-alias-link, currentColor)', width: 1.4, dash: '1 4', arrow: true }
};

var TOPO_TEXT = 'var(--dsw-alias-label-primary, currentColor)';
var TOPO_MUTED = 'var(--dsw-alias-label-secondary, currentColor)';
var TOPO_FAINT = 'var(--dsw-alias-label-tertiary, currentColor)';
var TOPO_NODE_BG = 'var(--dsw-alias-card-fill, var(--dsw-alias-bg-layer-1, transparent))';
var TOPO_NODE_BORDER = 'var(--dsw-alias-border-l3, currentColor)';
var TOPO_ACCENT = 'var(--rt-accent, var(--dsw-alias-state-business-primary, currentColor))';

/* ------------------------------------------------------------------ helpers */

function topoArr(value) {
  return Array.isArray(value) ? value : [];
}

function topoIsObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function topoText(value, fallback) {
  if (value === null || value === undefined) return fallback === undefined ? '' : fallback;
  var text = String(value);
  return text ? text : (fallback === undefined ? '' : fallback);
}

function topoNum(value) {
  var num = Number(value);
  return isFinite(num) ? num : null;
}

function topoClamp(value, min, max) {
  var num = topoNum(value);
  if (num === null) return min;
  if (num < min) return min;
  if (num > max) return max;
  return num;
}

function topoRound(value) {
  return Math.round(Number(value) * 10) / 10;
}

function topoSnap(value, grid) {
  var step = grid || TOPO_GRID;
  var num = Number(value);
  if (!isFinite(num)) return 0;
  return Math.round(num / step) * step;
}

function topoSnapUp(value, grid) {
  var step = grid || TOPO_GRID;
  var num = Number(value);
  if (!isFinite(num)) return 0;
  return Math.ceil(num / step) * step;
}

/* Orthogonal routing with 6px rounded corners: no beziers cutting across node
   bodies, and every segment is axis-aligned. */
function topoRoundedPath(points, radius) {
  var pts = points || [];
  if (!pts.length) return '';
  var r = radius === undefined ? TOPO_CORNER_R : radius;
  var d = 'M ' + topoRound(pts[0][0]) + ' ' + topoRound(pts[0][1]);
  for (var i = 1; i < pts.length - 1; i += 1) {
    var prev = pts[i - 1];
    var cur = pts[i];
    var next = pts[i + 1];
    var d1 = Math.hypot(cur[0] - prev[0], cur[1] - prev[1]);
    var d2 = Math.hypot(next[0] - cur[0], next[1] - cur[1]);
    var rr = Math.min(r, d1 / 2, d2 / 2);
    if (rr < 0.5) {
      d += ' L ' + topoRound(cur[0]) + ' ' + topoRound(cur[1]);
      continue;
    }
    var ax = cur[0] + ((prev[0] - cur[0]) / (d1 || 1)) * rr;
    var ay = cur[1] + ((prev[1] - cur[1]) / (d1 || 1)) * rr;
    var bx = cur[0] + ((next[0] - cur[0]) / (d2 || 1)) * rr;
    var by = cur[1] + ((next[1] - cur[1]) / (d2 || 1)) * rr;
    d += ' L ' + topoRound(ax) + ' ' + topoRound(ay) +
      ' Q ' + topoRound(cur[0]) + ' ' + topoRound(cur[1]) + ' ' + topoRound(bx) + ' ' + topoRound(by);
  }
  var last = pts[pts.length - 1];
  d += ' L ' + topoRound(last[0]) + ' ' + topoRound(last[1]);
  return d;
}

function topoNorm(value) {
  return topoText(value).trim().toLowerCase();
}

function topoTargetKey(value) {
  var text = topoNorm(value);
  text = text.replace(/^[a-z]+:\/\//, '').replace(/\/+$/, '');
  return text;
}

function topoHostOnly(value) {
  var text = topoTargetKey(value);
  var slash = text.indexOf('/');
  if (slash >= 0) text = text.slice(0, slash);
  var colon = text.indexOf(':');
  if (colon >= 0) text = text.slice(0, colon);
  return text;
}

function topoSlug(value) {
  var text = topoNorm(value).replace(/[^a-z0-9._:-]+/g, '-').replace(/^-+|-+$/g, '');
  return text.slice(0, 72);
}

function topoMakeId(prefix, value, index) {
  var slug = topoSlug(value) || 'node';
  return prefix + ':' + slug + ':' + String(index);
}

function topoTruncate(value, limit) {
  var text = topoText(value);
  if (text.length <= limit) return text;
  return text.slice(0, Math.max(1, limit - 1)) + '\u2026';
}

function topoWrapLines(value, maxChars, maxLines) {
  var text = topoText(value).replace(/\s+/g, ' ').trim();
  var limit = Math.max(6, Math.floor(maxChars) || 6);
  var lines = [];
  var rest = text;
  while (rest && lines.length < maxLines) {
    if (rest.length <= limit) {
      lines.push(rest);
      rest = '';
      break;
    }
    var cut = rest.lastIndexOf(' ', limit);
    if (cut < Math.floor(limit * 0.55)) cut = limit;
    lines.push(rest.slice(0, cut).replace(/\s+$/, ''));
    rest = rest.slice(cut).replace(/^\s+/, '');
  }
  if (!lines.length) lines.push('');
  if (rest && lines.length) {
    /* Content was dropped: make the truncation visible instead of ending on a
       half word that looks like a rendering bug. */
    var last = lines[lines.length - 1].replace(/\s+$/, '');
    if (last.length >= limit - 1) last = last.slice(0, Math.max(1, limit - 1)).replace(/\s+$/, '');
    lines[lines.length - 1] = last + '\u2026';
  }
  return lines.slice(0, maxLines);
}

function topoFill(text, vars) {
  if (!vars) return text;
  return String(text).replace(/\{(\w+)\}/g, function (match, key) {
    var value = vars[key];
    return value === null || value === undefined ? match : String(value);
  });
}

function topoT(lang, key, fallback, vars, translate) {
  var value = null;
  try {
    if (typeof translate === 'function') value = translate(key, vars);
    else if (RT && typeof RT.t === 'function') value = RT.t(lang, key, vars);
  } catch (error) {
    value = null;
  }
  if (value === null || value === undefined || value === '' || value === key) value = fallback;
  return topoFill(topoText(value, fallback), vars);
}

function topoTypeLabel(lang, type, translate) {
  if (TOPO_TYPE_ORDER.indexOf(type) < 0) return topoT(lang, 'topology.type.fact', TOPO_TYPE_LABEL.fact, null, translate);
  return topoT(lang, 'topology.type.' + type, TOPO_TYPE_LABEL[type], null, translate);
}

function topoEdgeLabel(lang, kind, translate) {
  var known = TOPO_EDGE_KINDS.indexOf(kind) >= 0 ? kind : 'parent';
  return topoT(lang, 'topology.edge.' + known, TOPO_EDGE_LABEL[known], null, translate);
}

function topoSevLabel(lang, id, translate) {
  var known = TOPO_SEV_ORDER.indexOf(id) >= 0 ? id : 'info';
  return topoT(lang, 'topology.severity.' + known, TOPO_SEV_LABEL[known] || known, null, translate);
}

function topoSeverity(input) {
  var node = topoIsObject(input) ? input : { severity: input };
  var raw = topoNorm(node.severity);
  var id = '';
  if (raw === 'info' || raw === 'informational' || raw === 'none') id = 'info';
  else if (raw === 'critical' || raw === 'crit') id = 'critical';
  else if (raw === 'high') id = 'high';
  else if (raw === 'medium' || raw === 'moderate') id = 'medium';
  else if (raw === 'low') id = 'low';
  else if (raw) {
    for (var i = 0; i < TOPO_SEV_ORDER.length; i += 1) {
      if (raw.indexOf(TOPO_SEV_ORDER[i]) >= 0) {
        id = TOPO_SEV_ORDER[i];
        break;
      }
    }
  }
  var score = topoNum(node.cvss);
  if (!id && score !== null) {
    if (score >= 9) id = 'critical';
    else if (score >= 7) id = 'high';
    else if (score >= 4) id = 'medium';
    else if (score > 0) id = 'low';
    else id = 'info';
  }
  if (!id) id = 'info';
  return { id: id, color: TOPO_SEV_TOKEN[id], score: score, weight: TOPO_SEV_WEIGHT[id] };
}

function topoStatusColor(status) {
  return TOPO_STATUS_COLOR[topoNorm(status)] || 'var(--dsw-alias-label-tertiary, currentColor)';
}

function topoTypeColor(type, severity) {
  if (type === 'finding') {
    var sev = severity && severity.color ? severity : topoSeverity(type === 'finding' ? 'high' : 'info');
    return sev.color || TOPO_TYPE_COLOR.finding;
  }
  return TOPO_TYPE_COLOR[type] || TOPO_TYPE_COLOR.fact;
}

/* -------------------------------------------------------------------- model */

function topoAssetMatchValues(node, candidate) {
  var meta = topoIsObject(node.meta) ? node.meta : {};
  var values = [
    node.asset,
    node.title,
    meta.host,
    meta.value,
    meta.endpointKey,
    meta.service,
    candidate && candidate.asset,
    candidate && candidate.title
  ];
  var out = [];
  var seen = {};
  values.forEach(function (value) {
    var key = topoTargetKey(value);
    if (!key || seen[key]) return;
    seen[key] = true;
    out.push(key);
  });
  return out;
}

function topoMatchAsset(assetValues, raw) {
  var target = topoTargetKey(raw);
  if (!target) return '';
  var targetHost = topoHostOnly(target);
  for (var i = 0; i < assetValues.length; i += 1) {
    var entry = assetValues[i];
    for (var j = 0; j < entry.values.length; j += 1) {
      var value = entry.values[j];
      var host = topoHostOnly(value);
      if (value === target || (targetHost && host === targetHost)) return entry.id;
      if (targetHost && host) {
        if (host.slice(-(targetHost.length + 1)) === '.' + targetHost) return entry.id;
        if (targetHost.slice(-(host.length + 1)) === '.' + host) return entry.id;
      }
      if (value.indexOf(target + '/') === 0 || target.indexOf(value + '/') === 0) return entry.id;
    }
  }
  return '';
}

function topoAssetSubtitle(node) {
  var meta = topoIsObject(node.meta) ? node.meta : {};
  var parts = [];
  if (node.asset && topoNorm(node.asset) !== topoNorm(node.title)) parts.push(node.asset);
  else if (meta.host) parts.push(meta.host);
  if (meta.service) parts.push(meta.service + (meta.port !== undefined && meta.port !== null && meta.port !== '' ? ':' + meta.port : ''));
  else if (meta.port !== undefined && meta.port !== null && meta.port !== '') parts.push(':' + meta.port);
  if (meta.technology) parts.push(meta.technology);
  if (!parts.length) parts.push(meta.kind || 'asset');
  return topoTruncate(parts.join(' \u00b7 '), 42);
}

function topoIsServiceBearing(node) {
  var meta = topoIsObject(node.meta) ? node.meta : {};
  var kind = topoNorm(meta.kind);
  if (kind === 'api-endpoint' || kind === 'endpoint' || kind === 'service') return true;
  if (topoText(meta.service)) return true;
  if (meta.port !== undefined && meta.port !== null && meta.port !== '') return true;
  return false;
}

function topoServiceTitle(node, meta) {
  var kind = topoNorm(meta.kind);
  if (kind === 'api-endpoint' || kind === 'endpoint' || topoText(meta.method)) {
    var method = topoText(meta.method, 'GET').toUpperCase();
    var path = topoText(meta.path, topoText(node.asset, topoText(node.title, '/')));
    return method + ' ' + path;
  }
  var service = topoText(meta.service, topoText(meta.technology, topoText(node.title, 'service')));
  var port = meta.port;
  if (port !== undefined && port !== null && port !== '') service += ':' + port;
  return service;
}

function topoSnapshotSignature(snapshot) {
  var source = topoIsObject(snapshot) ? snapshot : {};
  var engagement = topoIsObject(source.engagement) ? source.engagement : {};
  var scope = topoIsObject(engagement.scope) ? engagement.scope : {};
  var parts = [topoText(engagement.name), topoText(engagement.status), topoText(engagement.mode)];
  ['targets', 'domains', 'cidrs'].forEach(function (kind) {
    topoArr(scope[kind]).forEach(function (value) { parts.push(kind + ':' + value); });
  });
  function nodePart(node) {
    if (!topoIsObject(node)) return;
    var meta = topoIsObject(node.meta) ? node.meta : {};
    parts.push(
      node.id, node.type, node.title, node.asset, node.severity, node.cvss, node.status,
      node.parentId, meta.kind, meta.service, meta.port, meta.host, meta.method, meta.path
    );
  }
  topoArr(source.nodes).forEach(nodePart);
  topoArr(source.assets).forEach(nodePart);
  topoArr(source.edges).forEach(function (edge) {
    if (!topoIsObject(edge)) return;
    parts.push(edge.from, edge.to, edge.kind, edge.label);
  });
  return parts.join('|');
}

function buildTopology(snapshot) {
  var source = topoIsObject(snapshot) ? snapshot : {};
  var engagement = topoIsObject(source.engagement) ? source.engagement : {};
  var scope = topoIsObject(engagement.scope) ? engagement.scope : {};
  var rawNodes = topoArr(source.nodes).filter(topoIsObject);
  var rawAssets = topoArr(source.assets).filter(topoIsObject);
  var explicit = topoArr(source.edges).filter(topoIsObject);

  var pool = [];
  var poolIds = {};
  function addPool(node) {
    if (!topoIsObject(node) || node.id === undefined || node.id === null) return;
    var id = String(node.id);
    if (poolIds[id]) return;
    poolIds[id] = true;
    pool.push(node);
  }
  rawNodes.forEach(addPool);
  rawAssets.forEach(addPool);

  var candidates = [];
  var candidateById = {};
  var sequence = 0;
  var rootId = 'topo:engagement';

  function pushCandidate(candidate) {
    if (!candidate || candidate.id === undefined || candidate.id === null) return null;
    var id = String(candidate.id);
    if (candidateById[id]) return candidateById[id];
    candidate.id = id;
    candidate.seq = sequence;
    sequence += 1;
    candidates.push(candidate);
    candidateById[id] = candidate;
    return candidate;
  }

  pushCandidate({
    id: rootId,
    type: 'engagement',
    title: topoText(engagement.name, topoText(engagement.id, 'Engagement')),
    subtitle: topoText(engagement.client, 'PTES engagement'),
    asset: '',
    status: topoText(engagement.status),
    severity: 'info',
    meta: { kind: 'engagement' },
    parentId: null
  });

  var inferred = [];
  var assetIds = {};
  var assetValues = [];

  pool.forEach(function (node, index) {
    if (topoNorm(node.type) !== 'asset') return;
    var meta = topoIsObject(node.meta) ? node.meta : {};
    var id = node.id !== undefined && node.id !== null ? String(node.id) : topoMakeId('asset', node.title, index);
    if (assetIds[id]) return;
    var title = topoText(node.title, topoText(node.asset, topoText(meta.host, 'Asset')));
    var severity = topoSeverity(node);
    var candidate = pushCandidate({
      id: id,
      type: 'asset',
      title: title,
      subtitle: topoAssetSubtitle(node),
      asset: topoText(node.asset, topoText(meta.host, title)),
      status: topoText(node.status, 'discovered'),
      severity: severity.id,
      meta: {
        kind: topoText(meta.kind, 'host'),
        host: topoText(meta.host),
        port: meta.port,
        service: topoText(meta.service),
        technology: topoText(meta.technology)
      },
      parentId: rootId,
      isTarget: false
    });
    if (!candidate) return;
    assetIds[id] = true;
    assetValues.push({ id: id, values: topoAssetMatchValues(node, candidate) });

    if (topoIsServiceBearing(node)) {
      var serviceTitle = topoServiceTitle(node, meta);
      var serviceId = 'service:' + id + ':' + String(index);
      var serviceKind = topoNorm(meta.kind) === 'api-endpoint' || topoNorm(meta.kind) === 'endpoint' || topoText(meta.method)
        ? 'endpoint'
        : 'service';
      var serviceNode = pushCandidate({
        id: serviceId,
        type: 'service',
        title: serviceTitle,
        subtitle: topoTruncate([
          serviceKind === 'endpoint' ? topoText(meta.status ? 'HTTP ' + meta.status : '') : topoText(meta.technology),
          topoText(meta.technology)
        ].filter(Boolean).join(' \u00b7 '), 42) || (serviceKind === 'endpoint' ? 'endpoint' : 'service'),
        asset: candidate.asset,
        status: topoText(node.status, 'discovered'),
        severity: severity.id,
        meta: { kind: serviceKind, method: topoText(meta.method), path: topoText(meta.path), port: meta.port, service: topoText(meta.service) },
        parentId: id
      });
      if (serviceNode) inferred.push({ from: serviceId, to: id, kind: 'runs_on' });
    }
  });

  function resolveAssetId(node) {
    if (!topoIsObject(node)) return '';
    if (node.parentId !== undefined && node.parentId !== null && assetIds[String(node.parentId)]) return String(node.parentId);
    var direct = explicit.filter(function (edge) {
      return String(edge.from) === String(node.id) && assetIds[String(edge.to)];
    });
    if (direct.length) return String(direct[0].to);
    var matched = topoMatchAsset(assetValues, node.asset);
    if (matched) return matched;
    var meta = topoIsObject(node.meta) ? node.meta : {};
    if (meta.assetId && assetIds[String(meta.assetId)]) return String(meta.assetId);
    var queue = [{ id: String(node.id), depth: 0 }];
    var seen = {};
    seen[String(node.id)] = true;
    while (queue.length) {
      var current = queue.shift();
      if (current.depth >= 4) continue;
      for (var i = 0; i < explicit.length; i += 1) {
        var edge = explicit[i];
        if (String(edge.from) !== current.id) continue;
        var next = String(edge.to);
        if (seen[next]) continue;
        if (assetIds[next]) return next;
        seen[next] = true;
        queue.push({ id: next, depth: current.depth + 1 });
      }
    }
    return '';
  }

  pool.forEach(function (node, index) {
    if (topoNorm(node.type) !== 'finding') return;
    var id = node.id !== undefined && node.id !== null ? String(node.id) : topoMakeId('finding', node.title, index);
    if (candidateById[id]) return;
    var severity = topoSeverity(node);
    var assetId = resolveAssetId(node);
    var meta = topoIsObject(node.meta) ? node.meta : {};
    var candidate = pushCandidate({
      id: id,
      type: 'finding',
      title: topoText(node.title, 'Finding'),
      subtitle: topoTruncate([
        topoText(node.asset, topoText(meta.asset)),
        topoText(node.status),
        severity.id
      ].filter(Boolean).join(' \u00b7 '), 42),
      asset: topoText(node.asset, topoText(meta.asset)),
      status: topoText(node.status, 'unverified'),
      severity: severity.id,
      meta: { kind: 'finding', cwe: topoText(node.cwe), owasp: topoText(node.owasp) },
      parentId: assetId || rootId,
      linkedAsset: assetId
    });
    if (!candidate) return;
    if (assetId) inferred.push({ from: id, to: assetId, kind: 'proves' });
    else inferred.push({ from: id, to: rootId, kind: 'derived_from' });
  });

  ['goal', 'intent', 'fact'].forEach(function (type) {
    pool.forEach(function (node, index) {
      if (topoNorm(node.type) !== type) return;
      var id = node.id !== undefined && node.id !== null ? String(node.id) : topoMakeId(type, node.title, index);
      if (candidateById[id]) return;
      var severity = topoSeverity(node);
      var meta = topoIsObject(node.meta) ? node.meta : {};
      var linkedAsset = type === 'fact' ? resolveAssetId(node) : '';
      var parentId = '';
      if (linkedAsset) parentId = linkedAsset;
      else if (node.parentId !== undefined && node.parentId !== null) parentId = String(node.parentId);
      if (!parentId) parentId = rootId;
      var candidate = pushCandidate({
        id: id,
        type: type,
        title: topoText(node.title, TOPO_TYPE_LABEL[type] || 'Node'),
        subtitle: topoTruncate([
          topoText(node.asset, topoText(meta.asset)),
          topoText(node.phase),
          topoText(node.status)
        ].filter(Boolean).join(' \u00b7 '), 42),
        asset: topoText(node.asset, topoText(meta.asset)),
        status: topoText(node.status),
        severity: severity.id,
        meta: { kind: type },
        parentId: parentId || rootId,
        linkedAsset: linkedAsset
      });
      if (!candidate) return;
      if (linkedAsset) inferred.push({ from: id, to: linkedAsset, kind: 'derived_from' });
      else if (parentId) inferred.push({ from: parentId, to: id, kind: 'parent' });
    });
  });

  var scopeEntries = [];
  var scopeSeen = {};
  ['targets', 'domains', 'cidrs'].forEach(function (kind) {
    topoArr(scope[kind]).forEach(function (raw) {
      var value = topoText(raw).trim();
      if (!value) return;
      var key = kind + ':' + topoTargetKey(value);
      if (scopeSeen[key]) return;
      scopeSeen[key] = true;
      scopeEntries.push({ kind: kind === 'cidrs' ? 'cidr' : kind === 'domains' ? 'domain' : 'target', value: value });
    });
  });
  scopeEntries.forEach(function (entry, index) {
    var matched = topoMatchAsset(assetValues, entry.value);
    if (matched) {
      var asset = candidateById[matched];
      if (asset) {
        asset.isTarget = true;
        asset.scope = asset.scope || [];
        if (asset.scope.indexOf(entry.value) < 0) asset.scope.push(entry.value);
      }
    }
    var targetId = topoMakeId('target', entry.value, index);
    var target = pushCandidate({
      id: targetId,
      type: 'target',
      title: entry.value,
      subtitle: entry.kind,
      asset: entry.value,
      status: '',
      severity: 'info',
      meta: { kind: entry.kind },
      parentId: rootId
    });
    if (!target) return;
    inferred.push({ from: rootId, to: targetId, kind: 'parent' });
    if (matched) inferred.push({ from: targetId, to: matched, kind: 'identifies' });
  });

  candidates.forEach(function (node) {
    if (node.type === 'asset') inferred.push({ from: rootId, to: node.id, kind: 'parent' });
  });

  candidates.sort(function (a, b) {
    var pa = TOPO_TYPE_PRIORITY[a.type];
    var pb = TOPO_TYPE_PRIORITY[b.type];
    if (pa === undefined) pa = 9;
    if (pb === undefined) pb = 9;
    if (pa !== pb) return pa - pb;
    return a.seq - b.seq;
  });

  var hiddenNodes = Math.max(0, candidates.length - TOPO_MAX_NODES);
  var kept = candidates.slice(0, TOPO_MAX_NODES);
  var keptById = {};
  kept.forEach(function (node) { keptById[node.id] = node; });

  var edges = [];
  var edgeKeys = {};
  var pairKeys = {};
  function addEdge(from, to, kind, label, inferredEdge) {
    var a = topoText(from);
    var b = topoText(to);
    if (!a || !b || a === b) return;
    if (!keptById[a] || !keptById[b]) return;
    var normalized = TOPO_EDGE_KINDS.indexOf(kind) >= 0 ? kind : 'parent';
    var pair = a + '|' + b;
    if (inferredEdge && pairKeys[pair]) return;
    var key = pair + '|' + normalized;
    if (edgeKeys[key]) return;
    edgeKeys[key] = true;
    pairKeys[pair] = true;
    edges.push({ id: key, from: a, to: b, kind: normalized, label: topoText(label) });
  }

  explicit.forEach(function (edge) {
    addEdge(edge.from, edge.to, topoNorm(edge.kind), edge.label, false);
  });
  inferred.forEach(function (edge) {
    addEdge(edge.from, edge.to, topoNorm(edge.kind), '', true);
  });

  var hiddenEdges = Math.max(0, edges.length - TOPO_MAX_EDGES);
  edges = edges.slice(0, TOPO_MAX_EDGES);

  var byType = {};
  var severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  TOPO_TYPE_ORDER.forEach(function (type) { byType[type] = 0; });
  kept.forEach(function (node) {
    byType[node.type] = (byType[node.type] || 0) + 1;
    var sev = topoSeverity(node);
    severityCounts[sev.id] = (severityCounts[sev.id] || 0) + 1;
  });

  var signature = kept.map(function (node) {
    return [node.id, node.type, node.title, node.severity, node.status, node.parentId, node.linkedAsset].join('~');
  }).join('|') + '#' + edges.map(function (edge) {
    return [edge.from, edge.to, edge.kind].join('~');
  }).join('|');

  return {
    nodes: kept,
    edges: edges,
    hiddenNodes: hiddenNodes,
    hiddenEdges: hiddenEdges,
    byType: byType,
    severityCounts: severityCounts,
    scopeEntries: scopeEntries.length,
    signature: signature
  };
}

/* ------------------------------------------------------------------- layout */

function topoChildSort(a, b) {
  var order = { service: 0, finding: 1, fact: 2, target: 3, goal: 4, intent: 5 };
  var oa = order[a.type];
  var ob = order[b.type];
  if (oa === undefined) oa = 8;
  if (ob === undefined) ob = 8;
  if (oa !== ob) return oa - ob;
  var wa = topoSeverity(a).weight || 0;
  var wb = topoSeverity(b).weight || 0;
  if (wa !== wb) return wb - wa;
  return topoText(a.title).localeCompare(topoText(b.title));
}

function topoEdgeGeometry(from, to) {
  var fcx = from.x + from.w / 2;
  var fcy = from.y + from.h / 2;
  var tcx = to.x + to.w / 2;
  var tcy = to.y + to.h / 2;
  var sameBand = Math.abs(fcy - tcy) < Math.min(from.h, to.h) * 0.75;
  if (sameBand) {
    var dir = tcx >= fcx ? 1 : -1;
    var sx = dir > 0 ? from.x + from.w : from.x;
    var ex = dir > 0 ? to.x : to.x + to.w;
    var midX = (sx + ex) / 2;
    if (Math.abs(fcy - tcy) < 1) {
      return { d: topoRoundedPath([[sx, fcy], [ex, tcy]]), mx: topoRound(midX), my: topoRound(fcy) };
    }
    return {
      d: topoRoundedPath([[sx, fcy], [midX, fcy], [midX, tcy], [ex, tcy]]),
      mx: topoRound(midX),
      my: topoRound((fcy + tcy) / 2)
    };
  }
  var down = tcy > fcy;
  var sy = down ? from.y + from.h : from.y;
  var ey = down ? to.y : to.y + to.h;
  var midY = (sy + ey) / 2;
  return {
    d: topoRoundedPath([[fcx, sy], [fcx, midY], [tcx, midY], [tcx, ey]]),
    mx: topoRound((fcx + tcx) / 2),
    my: topoRound(midY)
  };
}

function layoutTopology(model, options) {
  var source = topoIsObject(model) ? model : {};
  var nodes = topoArr(source.nodes);
  var edges = topoArr(source.edges);
  var opts = topoIsObject(options) ? options : {};
  var gap = topoClamp(opts.gap === undefined ? TOPO_NODE_GAP : opts.gap, 12, 40);
  var pad = TOPO_PAD;
  var collapsed = opts.collapsed || {};
  function isCollapsed(id) {
    if (Array.isArray(collapsed)) return collapsed.indexOf(id) >= 0;
    return Boolean(collapsed[id]);
  }
  var nodeById = {};
  nodes.forEach(function (node) { if (node && node.id !== undefined) nodeById[String(node.id)] = node; });

  var assets = nodes.filter(function (node) { return node.type === 'asset'; });
  var assetsById = {};
  assets.forEach(function (node) { assetsById[node.id] = true; });
  var childrenByAsset = {};
  assets.forEach(function (node) { childrenByAsset[node.id] = []; });

  nodes.forEach(function (node) {
    if (!node || node.type === 'asset' || node.type === 'engagement') return;
    var parentId = node.parentId === undefined || node.parentId === null ? '' : String(node.parentId);
    if (parentId && childrenByAsset[parentId]) childrenByAsset[parentId].push(node);
  });

  var clustered = {};
  var clusters = assets.map(function (asset, index) {
    var allChildren = childrenByAsset[asset.id].slice().sort(topoChildSort);
    var folded = isCollapsed(asset.id);
    var shown = folded ? [] : allChildren.slice(0, TOPO_MAX_CHILDREN);
    var overflow = Math.max(0, allChildren.length - shown.length);
    allChildren.forEach(function (child) { clustered[child.id] = true; });
    var childCols = shown.length ? Math.max(1, Math.min(3, Math.ceil(Math.sqrt(shown.length)))) : 0;
    var childRows = shown.length ? Math.ceil(shown.length / childCols) : 0;
    var width = Math.max(TOPO_NODE_W, childCols * TOPO_NODE_W + Math.max(0, childCols - 1) * gap);
    var height = folded
      ? TOPO_CLUSTER_HEAD + TOPO_NODE_H + 14
      : TOPO_CLUSTER_HEAD + TOPO_NODE_H + (shown.length ? 24 + childRows * TOPO_NODE_H + (childRows - 1) * gap : 0) + 14;
    return {
      asset: asset,
      index: index,
      children: shown,
      total: allChildren.length,
      hidden: overflow,
      folded: folded,
      childCols: childCols,
      childRows: childRows,
      width: topoSnapUp(width),
      height: topoSnapUp(height),
      x: 0,
      y: 0
    };
  });

  /* Context nodes are scope targets and findings that are not already inside an
     asset cluster. The topology stays an attack-path view; facts/intents stay in
     the Flow graph. */
  var context = nodes.filter(function (node) {
    if (!node || node.type === 'asset' || node.type === 'engagement') return false;
    if (node.type !== 'finding' && node.type !== 'target') return false;
    return !clustered[node.id];
  }).sort(function (a, b) {
    var oa = TOPO_TYPE_ORDER.indexOf(a.type);
    var ob = TOPO_TYPE_ORDER.indexOf(b.type);
    if (oa !== ob) return oa - ob;
    return topoText(a.title).localeCompare(topoText(b.title));
  });

  var clusterCols = Math.max(1, Math.min(4, Math.ceil(Math.sqrt(Math.max(1, clusters.length)))));
  var colWidths = [];
  var rowHeights = [];
  clusters.forEach(function (cluster) {
    var col = cluster.index % clusterCols;
    var row = Math.floor(cluster.index / clusterCols);
    cluster.col = col;
    cluster.row = row;
    if (colWidths[col] === undefined || cluster.width > colWidths[col]) colWidths[col] = cluster.width;
    if (rowHeights[row] === undefined || cluster.height > rowHeights[row]) rowHeights[row] = cluster.height;
  });
  var gridWidth = 0;
  for (var c = 0; c < colWidths.length; c += 1) gridWidth += colWidths[c] || 0;
  if (colWidths.length > 1) gridWidth += (colWidths.length - 1) * TOPO_CLUSTER_GAP;
  var gridHeight = 0;
  for (var r = 0; r < rowHeights.length; r += 1) gridHeight += rowHeights[r] || 0;
  if (rowHeights.length > 1) gridHeight += (rowHeights.length - 1) * TOPO_CLUSTER_GAP;

  var contentW = Math.max(TOPO_NODE_W + pad * 2, gridWidth + pad * 2);
  if (!clusters.length && context.length) {
    var preferredCols = Math.max(1, Math.min(3, context.length));
    contentW = Math.max(contentW, preferredCols * TOPO_NODE_W + Math.max(0, preferredCols - 1) * gap + pad * 2);
  }
  var items = [];
  var itemById = {};
  var maxBottom = pad + TOPO_NODE_H;
  var maxRight = 0;

  function addItem(node, x, y, clusterId) {
    var sx = topoSnap(x);
    var sy = topoSnap(y);
    var item = Object.assign({}, node, {
      x: sx,
      y: sy,
      w: TOPO_NODE_W,
      h: TOPO_NODE_H,
      clusterId: clusterId || ''
    });
    items.push(item);
    itemById[item.id] = item;
    if (item.y + item.h > maxBottom) maxBottom = item.y + item.h;
    if (item.x + item.w > maxRight) maxRight = item.x + item.w;
    return item;
  }

  var root = nodeById['topo:engagement'];
  if (root) addItem(root, (contentW - TOPO_NODE_W) / 2, pad, '');

  var capacity = Math.max(1, Math.floor((contentW - pad * 2 + gap) / (TOPO_NODE_W + gap)));
  var contextRows = context.length ? Math.ceil(context.length / capacity) : 0;
  var contextStartY = pad + TOPO_NODE_H + 36;
  for (var rowIndex = 0; rowIndex < contextRows; rowIndex += 1) {
    var rowItems = context.slice(rowIndex * capacity, rowIndex * capacity + capacity);
    var rowWidth = rowItems.length * TOPO_NODE_W + Math.max(0, rowItems.length - 1) * gap;
    var startX = (contentW - rowWidth) / 2;
    rowItems.forEach(function (node, index) {
      addItem(node, startX + index * (TOPO_NODE_W + gap), contextStartY + rowIndex * (TOPO_NODE_H + gap), '');
    });
  }
  var contextBottom = contextRows ? contextStartY + contextRows * (TOPO_NODE_H + gap) - gap : 0;
  var clusterStartY = (contextRows ? contextBottom + 40 : pad + TOPO_NODE_H + 36);

  var rowOffset = [];
  var running = 0;
  for (var rh = 0; rh < rowHeights.length; rh += 1) {
    rowOffset[rh] = running;
    running += (rowHeights[rh] || 0) + TOPO_CLUSTER_GAP;
  }
  var colOffset = [];
  running = 0;
  for (var cw = 0; cw < colWidths.length; cw += 1) {
    colOffset[cw] = running;
    running += (colWidths[cw] || 0) + TOPO_CLUSTER_GAP;
  }
  var gridStartX = (contentW - gridWidth) / 2;

  clusters.forEach(function (cluster) {
    var colX = gridStartX + (colOffset[cluster.col] || 0);
    var rowY = clusterStartY + (rowOffset[cluster.row] || 0);
    cluster.x = topoSnap(colX + ((colWidths[cluster.col] || cluster.width) - cluster.width) / 2);
    cluster.y = topoSnap(rowY);
    if (cluster.y + cluster.height > maxBottom) maxBottom = cluster.y + cluster.height;
    if (cluster.x + cluster.width > maxRight) maxRight = cluster.x + cluster.width;

    addItem(cluster.asset, cluster.x + (cluster.width - TOPO_NODE_W) / 2, cluster.y + TOPO_CLUSTER_HEAD, cluster.asset.id);
    var children = cluster.children;
    if (!children.length) return;
    var childArea = cluster.childCols * TOPO_NODE_W + Math.max(0, cluster.childCols - 1) * gap;
    var childStartX = cluster.x + (cluster.width - childArea) / 2;
    children.forEach(function (child, index) {
      var col = index % cluster.childCols;
      var row = Math.floor(index / cluster.childCols);
      addItem(
        child,
        childStartX + col * (TOPO_NODE_W + gap),
        cluster.y + TOPO_CLUSTER_HEAD + TOPO_NODE_H + 24 + row * (TOPO_NODE_H + gap),
        cluster.asset.id
      );
    });
  });

  var layoutEdges = [];
  edges.forEach(function (edge) {
    if (!edge) return;
    var from = itemById[String(edge.from)];
    var to = itemById[String(edge.to)];
    if (!from || !to) return;
    var geometry = topoEdgeGeometry(from, to);
    var style = TOPO_EDGE_STYLE[edge.kind] || TOPO_EDGE_STYLE.parent;
    layoutEdges.push({
      id: edge.id,
      from: edge.from,
      to: edge.to,
      kind: TOPO_EDGE_KINDS.indexOf(edge.kind) >= 0 ? edge.kind : 'parent',
      label: topoText(edge.label),
      d: geometry.d,
      mx: geometry.mx,
      my: geometry.my,
      style: style,
      fromTitle: from.title,
      toTitle: to.title
    });
  });

  var order = items.slice().sort(function (a, b) {
    if (a.id === 'topo:engagement') return -1;
    if (b.id === 'topo:engagement') return 1;
    if (a.y !== b.y) return a.y - b.y;
    if (a.x !== b.x) return a.x - b.x;
    return topoText(a.id).localeCompare(topoText(b.id));
  }).map(function (item) { return item.id; });

  var clustersOut = clusters.map(function (cluster) {
    return {
      id: cluster.asset.id,
      title: cluster.asset.title,
      x: topoRound(cluster.x),
      y: topoRound(cluster.y),
      w: topoRound(cluster.width),
      h: topoRound(cluster.height),
      count: cluster.children.length,
      total: cluster.total,
      hidden: cluster.hidden,
      folded: cluster.folded
    };
  });

  var boundsW = topoSnapUp(Math.max(contentW, maxRight + pad));
  var boundsH = topoSnapUp(Math.max(maxBottom + pad, TOPO_NODE_H + pad * 2));

  return {
    nodes: items,
    edges: layoutEdges.slice(0, TOPO_MAX_EDGES),
    clusters: clustersOut,
    order: order,
    bounds: {
      minX: 0,
      minY: 0,
      width: boundsW,
      height: boundsH
    },
    nodeW: TOPO_NODE_W,
    nodeH: TOPO_NODE_H,
    hiddenNodes: source.hiddenNodes || 0,
    hiddenEdges: source.hiddenEdges || 0,
    key: topoText(source.signature) + '@' + gap + '@' + JSON.stringify(
      Object.keys(collapsed && !Array.isArray(collapsed) ? collapsed : {}).sort().filter(function (id) {
        return Boolean(collapsed[id]);
      })
    ) + '@' + topoSnapUp(maxBottom + pad + maxRight + pad),
    byType: source.byType || {},
    severityCounts: source.severityCounts || {}
  };
}

/* Fit is computed from the explicit node rectangles that are actually drawn,
   not from the padded cluster canvas: collapsed clusters and empty padding must
   not shrink the diagram into unreadability. */
function topoExplicitBounds(layout) {
  var nodes = topoArr(layout && layout.nodes);
  var fallback = layout && topoIsObject(layout.bounds) ? layout.bounds : { minX: 0, minY: 0, width: TOPO_NODE_W, height: TOPO_NODE_H };
  if (!nodes.length) return fallback;
  var minX = Infinity;
  var minY = Infinity;
  var maxX = -Infinity;
  var maxY = -Infinity;
  nodes.forEach(function (item) {
    if (!topoIsObject(item)) return;
    var x = topoNum(item.x);
    var y = topoNum(item.y);
    var w = topoNum(item.w);
    var hh = topoNum(item.h);
    if (!isFinite(x) || !isFinite(y) || !isFinite(w) || !isFinite(hh)) return;
    if (x < minX) minX = x;
    if (y < minY) minY = y;
    if (x + w > maxX) maxX = x + w;
    if (y + hh > maxY) maxY = y + hh;
  });
  if (!isFinite(minX) || maxX <= minX || maxY <= minY) return fallback;
  var pad = 12;
  return {
    minX: minX - pad,
    minY: minY - pad,
    width: maxX - minX + pad * 2,
    height: maxY - minY + pad * 2
  };
}

function fitTopologyView(size, bounds, minScale, anchor) {
  var width = Math.max(1, (topoIsObject(size) && topoNum(size.w)) || 0);
  var height = Math.max(1, (topoIsObject(size) && topoNum(size.h)) || 0);
  var boxW = Math.max(120, (topoIsObject(bounds) && topoNum(bounds.width)) || 120);
  var boxH = Math.max(120, (topoIsObject(bounds) && topoNum(bounds.height)) || 120);
  var scale = Math.min((width - 28) / boxW, (height - 28) / boxH, 1);
  scale = topoClamp(scale, minScale === undefined ? TOPO_MIN_K : minScale, TOPO_MAX_K);
  var minX = (topoIsObject(bounds) && topoNum(bounds.minX)) || 0;
  var minY = (topoIsObject(bounds) && topoNum(bounds.minY)) || 0;
  /* 'start' anchors the first explicit node at the top-left margin, so a
     readable floor never cuts both edges of the diagram. */
  if (anchor === 'start') {
    return { k: scale, x: 14 - minX * scale, y: 14 - minY * scale };
  }
  return {
    k: scale,
    x: (width - boxW * scale) / 2 - minX * scale,
    y: (height - boxH * scale) / 2 - minY * scale
  };
}

/* Readable default: use the natural fit when it is at least 0.55, otherwise
   anchor at 0.55 and let the minimap/pan cover the overflow. */
function defaultTopologyView(size, bounds) {
  var fit = fitTopologyView(size, bounds, TOPO_MIN_K);
  if (fit.k >= TOPO_FIT_MIN_K) return fit;
  return fitTopologyView(size, bounds, TOPO_FIT_MIN_K, 'start');
}

function centerTopologyView(size, bounds, k) {
  var width = Math.max(1, (topoIsObject(size) && topoNum(size.w)) || 0);
  var height = Math.max(1, (topoIsObject(size) && topoNum(size.h)) || 0);
  var boxW = Math.max(120, (topoIsObject(bounds) && topoNum(bounds.width)) || 120);
  var boxH = Math.max(120, (topoIsObject(bounds) && topoNum(bounds.height)) || 120);
  var scale = topoClamp(k === undefined ? 1 : k, TOPO_MIN_K, TOPO_MAX_K);
  var minX = (topoIsObject(bounds) && topoNum(bounds.minX)) || 0;
  var minY = (topoIsObject(bounds) && topoNum(bounds.minY)) || 0;
  return {
    k: scale,
    x: (width - boxW * scale) / 2 - minX * scale,
    y: (height - boxH * scale) / 2 - minY * scale
  };
}

function topoNeighborNode(layout, currentId, direction) {
  if (!topoIsObject(layout) || !topoArr(layout.nodes).length) return '';
  var current = null;
  for (var i = 0; i < layout.nodes.length; i += 1) {
    if (layout.nodes[i].id === currentId) {
      current = layout.nodes[i];
      break;
    }
  }
  if (!current) return '';
  var cx = current.x + current.w / 2;
  var cy = current.y + current.h / 2;
  var best = null;
  var bestScore = Infinity;
  layout.nodes.forEach(function (candidate) {
    if (candidate.id === current.id) return;
    var dx = candidate.x + candidate.w / 2 - cx;
    var dy = candidate.y + candidate.h / 2 - cy;
    var forward = 0;
    var sideways = 0;
    if (direction === 'right') { forward = dx; sideways = Math.abs(dy); }
    else if (direction === 'left') { forward = -dx; sideways = Math.abs(dy); }
    else if (direction === 'down') { forward = dy; sideways = Math.abs(dx); }
    else if (direction === 'up') { forward = -dy; sideways = Math.abs(dx); }
    else return;
    if (forward < 8) return;
    var score = forward + sideways * 1.7;
    if (score < bestScore) {
      bestScore = score;
      best = candidate.id;
    }
  });
  return best || '';
}

function topoNeighborIds(edges, id) {
  var set = {};
  if (!id) return set;
  topoArr(edges).forEach(function (edge) {
    if (String(edge.from) === String(id)) set[String(edge.to)] = true;
    else if (String(edge.to) === String(id)) set[String(edge.from)] = true;
  });
  return set;
}

/* -------------------------------------------------------------------- styles */

var TOPO_CSS = [
  '.rt-topo-root{position:relative;display:flex;flex-direction:column;width:100%;max-width:100%;min-width:0;min-height:320px;box-sizing:border-box;overflow:hidden;font:inherit;font-size:12px;color:' + TOPO_TEXT + '}',
  '.rt-topo-toolbar{display:flex;align-items:center;gap:7px;flex-wrap:wrap;padding:7px 10px;border-bottom:1px solid var(--dsw-alias-border-l1,currentColor);min-width:0}',
  '.rt-topo-title{display:flex;align-items:baseline;gap:8px;margin-right:auto;min-width:0;font-weight:650;font-size:12.5px;letter-spacing:.01em}',
  '.rt-topo-count{font-weight:500;font-size:11px;color:' + TOPO_MUTED + ';font-variant-numeric:tabular-nums;white-space:nowrap}',
  '.rt-topo-bars{display:flex;align-items:center;gap:2px;height:8px;min-width:72px;max-width:180px;flex:1 1 96px;border-radius:999px;overflow:hidden;background:var(--dsw-alias-bg-layer-2,transparent)}',
  '.rt-topo-bar{display:block;height:100%;min-width:2px}',
  '.rt-topo-bar-legend{display:flex;flex-wrap:wrap;gap:2px 10px;grid-column:1/-1;font-size:10px;color:' + TOPO_MUTED + '}',
  '.rt-topo-bar-legend span{display:inline-flex;align-items:center;gap:4px;white-space:nowrap}',
  '.rt-topo-selected{max-width:180px;font-size:11px;color:' + TOPO_MUTED + ';white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
  '.rt-topo-controls{display:flex;align-items:center;gap:4px;flex-wrap:wrap}',
  '.rt-topo-btn{appearance:none;-webkit-appearance:none;border:1px solid var(--dsw-alias-border-l2,currentColor);background:var(--dsw-alias-button-tool-bar-fill,transparent);color:inherit;border-radius:7px;height:26px;min-width:26px;padding:0 8px;font:inherit;font-size:11.5px;line-height:1;display:inline-flex;align-items:center;justify-content:center;cursor:pointer;transition:background .14s ease,border-color .14s ease}',
  '.rt-topo-btn:hover:not(:disabled){background:var(--dsw-alias-interactive-bg-hover,transparent);border-color:var(--dsw-alias-border-l3,currentColor)}',
  '.rt-topo-btn:active:not(:disabled){background:var(--dsw-alias-interactive-bg-active,transparent)}',
  '.rt-topo-btn:disabled{opacity:.4;cursor:default}',
  '.rt-topo-btn:focus-visible{outline:2px solid ' + TOPO_ACCENT + ';outline-offset:2px}',
  '.rt-topo-zoom{min-width:44px;text-align:center;font-size:11px;font-variant-numeric:tabular-nums;color:' + TOPO_MUTED + '}',
  '.rt-topo-stage{position:relative;flex:1 1 auto;min-height:0;overflow:hidden;contain:layout paint;background-color:color-mix(in srgb,' + TOPO_MUTED + ' 5%,transparent)}',
  '.rt-topo-svg{display:block;width:100%;height:100%;touch-action:pan-y;user-select:none;-webkit-user-select:none;cursor:grab;outline:none}',
  '.rt-topo-svg:focus-visible{outline:2px solid ' + TOPO_ACCENT + ';outline-offset:-2px}',
  '.rt-topo-svg.rt-topo-panning{cursor:grabbing}',
  '.rt-topo-svg text{font-family:inherit}',
  '.rt-topo-cluster{transition:opacity .14s ease}',
  '.rt-topo-cluster-toggle{cursor:pointer;outline:none}',
  '.rt-topo-cluster-toggle:focus-visible{outline:2px solid ' + TOPO_ACCENT + ';outline-offset:1px}',
  '.rt-topo-node{cursor:pointer;outline:none;transition:opacity .14s ease}',
  '.rt-topo-node .rt-topo-bg{transition:stroke .14s ease,fill .14s ease,stroke-width .14s ease}',
  '.rt-topo-node:hover .rt-topo-bg{stroke:' + TOPO_ACCENT + ';fill:var(--dsw-alias-card-fill-hover,' + TOPO_NODE_BG + ')}',
  '.rt-topo-node .rt-topo-focus-ring{opacity:0;transition:opacity .14s ease}',
  '.rt-topo-node:focus-visible .rt-topo-focus-ring{opacity:1}',
  '.rt-topo-node.rt-topo-dim{opacity:.2}',
  '.rt-topo-node.rt-topo-neighbor .rt-topo-bg{stroke:' + TOPO_ACCENT + ';stroke-width:1.8}',
  '.rt-topo-node.rt-topo-selected-node .rt-topo-bg{stroke-width:2.2}',
  '.rt-topo-edge{transition:opacity .14s ease,stroke-width .14s ease}',
  '.rt-topo-edge.rt-topo-dim{opacity:.16}',
  '.rt-topo-empty{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:8px;padding:24px;text-align:center}',
  '.rt-topo-empty-title{font-size:13px;font-weight:650}',
  '.rt-topo-empty-hint{margin:0;max-width:360px;font-size:11.5px;line-height:1.5;color:' + TOPO_MUTED + '}',
  '.rt-topo-legend{position:absolute;left:10px;bottom:10px;z-index:2;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:3px 12px;padding:8px 10px;border:1px solid var(--dsw-alias-border-l2,currentColor);border-radius:9px;background:var(--dsw-alias-bg-layer-1,transparent);box-shadow:0 8px 28px rgba(0,0,0,.18);font-size:10.5px;color:' + TOPO_MUTED + ';max-width:min(380px,calc(100% - 20px))}',
  '.rt-topo-legend-row{display:flex;align-items:center;gap:6px;min-width:0;white-space:nowrap}',
  '.rt-topo-legend-line{display:inline-block;width:18px;height:0;border-top-width:2px;border-top-style:solid}',
  '.rt-topo-legend-title{grid-column:1/-1;font-size:10px;font-weight:650;letter-spacing:.06em;text-transform:uppercase;color:' + TOPO_FAINT + '}',
  '.rt-topo-minimap{opacity:.8;cursor:grab;touch-action:none;transition:opacity .14s ease}',
  '.rt-topo-minimap:hover{opacity:1}',
  '.rt-topo-minimap.rt-topo-minimap-drag{cursor:grabbing}',
  '.rt-topo-sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}',
  '.rt-topo-no-motion .rt-topo-node,.rt-topo-no-motion .rt-topo-edge,.rt-topo-no-motion .rt-topo-cluster,.rt-topo-no-motion .rt-topo-bg,.rt-topo-no-motion .rt-topo-minimap{transition:none!important;animation:none!important}',
  '@media (prefers-reduced-motion: reduce){.rt-topo-root *{transition:none!important;animation:none!important}}',
  '@media (max-width:520px){.rt-topo-selected{display:none}.rt-topo-bars{display:none}.rt-topo-toolbar{gap:5px;padding:6px 8px}}'
].join('\n');

function TopologyStyles() {
  return RT.h('style', { 'data-redteam-topology': 'true' }, TOPO_CSS);
}

/* ------------------------------------------------------------------ renderer */

function topoNodeElement(item, ctx) {
  var h = ctx.h;
  var lang = ctx.lang;
  var translate = ctx.translate;
  var severity = topoSeverity(item);
  var typeColor = item.type === 'finding' ? severity.color : (TOPO_TYPE_COLOR[item.type] || TOPO_TYPE_COLOR.fact);
  var typeLabel = topoTypeLabel(lang, item.type, translate);
  var sevLabel = topoSevLabel(lang, severity.id, translate);
  var statusLabel = item.status ? topoText(item.status) : '';
  var selected = ctx.selectedId === item.id;
  var neighbor = Boolean(ctx.neighbors[item.id]);
  var dim = Boolean(ctx.activeId) && !selected && !neighbor;
  var titleLines = topoWrapLines(item.title, 24, 2);
  var chipW = Math.max(46, sevLabel.length * 5.4 + 12);
  /* Keep the subtitle inside the space left of the severity chip. */
  var subtitleMax = Math.max(8, Math.floor((item.w - chipW - 34) / 5.4));
  var subtitle = topoTruncate(item.subtitle, subtitleMax);
  var aria = typeLabel + ': ' + topoText(item.title) + ', ' + sevLabel + (statusLabel ? ', ' + statusLabel : '');
  var tooltip = [
    typeLabel + ': ' + topoText(item.title),
    item.subtitle ? item.subtitle : '',
    'Severity: ' + sevLabel,
    statusLabel ? 'Status: ' + statusLabel : '',
    item.isTarget ? 'Scope target' : ''
  ].filter(Boolean).join(' \u00b7 ');

  var children = [];
  children.push(h('title', { key: 't' }, tooltip));
  children.push(h('rect', {
    key: 'bg',
    className: 'rt-topo-bg',
    x: 0,
    y: 0,
    width: item.w,
    height: item.h,
    rx: 11,
    fill: TOPO_NODE_BG,
    stroke: selected ? TOPO_ACCENT : TOPO_NODE_BORDER,
    strokeWidth: selected ? 2 : 1
  }));
  children.push(h('rect', {
    key: 'focus',
    className: 'rt-topo-focus-ring',
    x: 2,
    y: 2,
    width: item.w - 4,
    height: item.h - 4,
    rx: 9,
    fill: 'none',
    stroke: TOPO_ACCENT,
    strokeWidth: 2
  }));
  if (selected) {
    children.push(h('rect', {
      key: 'sel',
      x: 4,
      y: 4,
      width: item.w - 8,
      height: item.h - 8,
      rx: 8,
      fill: 'none',
      stroke: TOPO_ACCENT,
      strokeWidth: 1,
      strokeDasharray: '4 4'
    }));
  }
  children.push(h('rect', {
    key: 'stripe',
    x: 4,
    y: 12,
    width: 4,
    height: item.h - 24,
    rx: 2,
    fill: severity.color
  }));
  children.push(h('text', {
    key: 'type',
    x: 16,
    y: 19,
    fill: typeColor,
    fontSize: 9,
    fontWeight: 700,
    letterSpacing: '.08em'
  }, (typeLabel + (item.isTarget ? ' \u00b7 TARGET' : '')).toUpperCase()));
  children.push(h('circle', {
    key: 'status',
    cx: item.w - 18,
    cy: 18,
    r: 4,
    fill: topoStatusColor(item.status),
    stroke: TOPO_NODE_BG,
    strokeWidth: 1.5
  }));
  titleLines.forEach(function (line, index) {
    children.push(h('text', {
      key: 'title-' + index,
      x: 16,
      y: 40 + index * 15,
      fill: TOPO_TEXT,
      fontSize: 12.5,
      fontWeight: 650
    }, line));
  });
  children.push(h('text', {
    key: 'sub',
    x: 16,
    y: 79,
    fill: TOPO_MUTED,
    fontSize: 10
  }, subtitle));
  children.push(h('rect', {
    key: 'chip-bg',
    x: item.w - chipW - 12,
    y: 65,
    width: chipW,
    height: 16,
    rx: 8,
    fill: severity.color,
    fillOpacity: 0.16,
    stroke: severity.color,
    strokeOpacity: 0.55
  }));
  children.push(h('text', {
    key: 'chip-text',
    x: item.w - chipW / 2 - 12,
    y: 76.5,
    fill: severity.color,
    fontSize: 9,
    fontWeight: 700,
    textAnchor: 'middle',
    letterSpacing: '.04em'
  }, sevLabel.toUpperCase()));

  return h('g', {
    key: item.id,
    transform: 'translate(' + topoRound(item.x) + ' ' + topoRound(item.y) + ')',
    'data-topo-node': item.type,
    'data-topo-type': item.type,
    'data-node-id': item.id,
    className: 'rt-topo-node' + (dim ? ' rt-topo-dim' : '')
      + (selected ? ' rt-topo-selected-node' : '')
      + (neighbor && !selected ? ' rt-topo-neighbor' : ''),
    role: 'button',
    tabIndex: 0,
    'aria-label': aria,
    'aria-pressed': selected ? 'true' : 'false',
    ref: function (element) { ctx.nodeRefs.current[item.id] = element; },
    onClick: function (event) {
      if (event && typeof event.stopPropagation === 'function') event.stopPropagation();
      ctx.onSelect(item);
    },
    onKeyDown: function (event) { ctx.onNodeKeyDown(event, item); },
    onMouseEnter: function () { ctx.onHover(item.id); },
    onMouseLeave: function () { ctx.onHover(''); },
    onFocus: function () { ctx.onHover(item.id); },
    onBlur: function () { ctx.onHover(''); }
  }, children);
}

function topoEdgeElement(edge, ctx) {
  var h = ctx.h;
  var style = edge.style || TOPO_EDGE_STYLE.parent;
  var connected = ctx.activeId && (String(edge.from) === ctx.activeId || String(edge.to) === ctx.activeId);
  var dim = Boolean(ctx.activeId) && !connected;
  var props = {
    key: edge.id,
    className: 'rt-topo-edge' + (dim ? ' rt-topo-dim' : ''),
    d: edge.d,
    fill: 'none',
    stroke: style.color,
    strokeWidth: connected ? Math.max(style.width, 2.5) : style.width,
    strokeLinecap: 'round',
    strokeLinejoin: 'round',
    opacity: connected ? 1 : 0.82
  };
  if (style.dash) props.strokeDasharray = style.dash;
  if (style.arrow) props.markerEnd = 'url(#' + ctx.uid + '-arrow-' + edge.kind + ')';
  return h('path', props, h('title', { key: 'title' },
    topoText(edge.fromTitle) + ' \u2192 ' + topoText(edge.toTitle) + ' \u00b7 ' + topoEdgeLabel(ctx.lang, edge.kind, ctx.translate)));
}

function Topology(props) {
  var React = RT.React;
  var h = RT.h || (React && React.createElement);
  var snapshot = (props && props.snapshot) || {};
  var lang = (props && props.lang) || snapshot.lang || 'en';
  var translate = props && props.t;
  var onSelect = props && props.onSelect;

  var stageRef = React.useRef(null);
  var viewRef = React.useRef({ k: 1, x: 0, y: 0 });
  var sizeRef = React.useRef({ w: 820, h: 300 });
  var dragRef = React.useRef(null);
  var rafRef = React.useRef(0);
  var pendingRef = React.useRef(null);
  var interactedRef = React.useRef(false);
  var fittedRef = React.useRef('');
  var nodeRefs = React.useRef({});
  var uidRef = React.useRef('rttopo' + String(Math.floor(Math.random() * 1e6)));

  var sizeState = React.useState({ w: 820, h: 300 });
  var size = sizeState[0];
  var setSize = sizeState[1];
  var viewState = React.useState({ k: 1, x: 0, y: 0 });
  var view = viewState[0];
  var setView = viewState[1];
  var selectedState = React.useState('');
  var selectedId = selectedState[0];
  var setSelectedId = selectedState[1];
  var hoverState = React.useState('');
  var hoverId = hoverState[0];
  var setHoverId = hoverState[1];
  var legendState = React.useState(false);
  var legendOpen = legendState[0];
  var setLegendOpen = legendState[1];
  var reducedState = React.useState(false);
  var reduced = reducedState[0];
  var setReduced = reducedState[1];
  var dragState = React.useState(false);
  var dragging = dragState[0];
  var setDragging = dragState[1];
  var collapseState = React.useState({});
  var collapsed = collapseState[0];
  var setCollapsed = collapseState[1];
  var miniDragRef = React.useRef(null);
  var miniDraggingState = React.useState(false);
  var miniDragging = miniDraggingState[0];
  var setMiniDragging = miniDraggingState[1];

  sizeRef.current = size;
  viewRef.current = view;

  var snapshotSig = React.useMemo(function () { return topoSnapshotSignature(snapshot); }, [snapshot]);
  var model = React.useMemo(function () { return buildTopology(snapshot); }, [snapshotSig]);
  var collapsedKey = Object.keys(collapsed || {}).sort().filter(function (id) {
    return Boolean(collapsed[id]);
  }).join(',');
  var layout = React.useMemo(function () {
    return layoutTopology(model, { collapsed: collapsed });
  }, [model.signature, collapsedKey]);

  var selectedItem = null;
  if (selectedId) {
    for (var si = 0; si < layout.nodes.length; si += 1) {
      if (layout.nodes[si].id === selectedId) {
        selectedItem = layout.nodes[si];
        break;
      }
    }
  }
  var activeId = hoverId || selectedId || '';
  var neighbors = hoverId ? topoNeighborIds(layout.edges, hoverId) : (selectedId ? topoNeighborIds(layout.edges, selectedId) : {});

  function scheduleView(next) {
    pendingRef.current = next;
    if (rafRef.current) return;
    var run = function () {
      rafRef.current = 0;
      var value = pendingRef.current;
      pendingRef.current = null;
      if (value) setView(value);
    };
    if (typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
      rafRef.current = window.requestAnimationFrame(run);
    } else {
      run();
    }
  }

  function zoomAt(factor, centerX, centerY) {
    var current = viewRef.current;
    var nextK = topoClamp(current.k * factor, TOPO_MIN_K, TOPO_MAX_K);
    if (Math.abs(nextK - current.k) < 0.0005) return;
    var ratio = nextK / current.k;
    interactedRef.current = true;
    scheduleView({
      k: nextK,
      x: centerX - (centerX - current.x) * ratio,
      y: centerY - (centerY - current.y) * ratio
    });
  }

  function zoomFromCenter(factor) {
    var box = sizeRef.current || { w: 820, h: 300 };
    zoomAt(factor, (box.w || 820) / 2, (box.h || 300) / 2);
  }

  function fitNow() {
    if (!layout.nodes.length) return;
    interactedRef.current = false;
    setView(fitTopologyView(sizeRef.current, topoExplicitBounds(layout), TOPO_MIN_K));
  }

  function resetNow() {
    if (!layout.nodes.length) return;
    interactedRef.current = true;
    setView(centerTopologyView(sizeRef.current, topoExplicitBounds(layout), 1));
  }

  function centerNow() {
    if (!layout.nodes.length) return;
    interactedRef.current = true;
    setView(centerTopologyView(sizeRef.current, topoExplicitBounds(layout), viewRef.current.k));
  }

  function toggleCluster(id) {
    if (!id) return;
    setCollapsed(function (previous) {
      var next = Object.assign({}, previous || {});
      if (next[id]) delete next[id];
      else next[id] = true;
      return next;
    });
  }

  function selectNode(item) {
    var id = item ? item.id : '';
    setSelectedId(id);
    if (typeof onSelect === 'function') {
      try { onSelect(id, item || null); } catch (error) { /* host handler is best effort */ }
    }
  }

  function handleNodeKeyDown(event, item) {
    if (!event) return;
    var key = event.key;
    if (key === 'Enter' || key === ' ' || key === 'Spacebar') {
      event.preventDefault();
      event.stopPropagation();
      selectNode(item);
      return;
    }
    if (key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      selectNode(null);
      return;
    }
    var direction = key === 'ArrowRight' ? 'right'
      : key === 'ArrowLeft' ? 'left'
        : key === 'ArrowDown' ? 'down'
          : key === 'ArrowUp' ? 'up' : '';
    if (direction) {
      event.preventDefault();
      event.stopPropagation();
      var next = topoNeighborNode(layout, item.id, direction);
      if (!next) return;
      var element = nodeRefs.current[next];
      if (element && typeof element.focus === 'function') {
        try { element.focus(); } catch (error) { /* focus is best effort */ }
      }
      return;
    }
    if (key === 'Home' || key === 'End') {
      event.preventDefault();
      event.stopPropagation();
      var targetId = key === 'Home' ? layout.order[0] : layout.order[layout.order.length - 1];
      var target = nodeRefs.current[targetId];
      if (target && typeof target.focus === 'function') {
        try { target.focus(); } catch (error) { /* focus is best effort */ }
      }
    }
  }

  function handleSvgKeyDown(event) {
    if (!event) return;
    var key = event.key;
    if (key === '+' || key === '=') {
      event.preventDefault();
      zoomFromCenter(1.18);
    } else if (key === '-' || key === '_') {
      event.preventDefault();
      zoomFromCenter(1 / 1.18);
    } else if (key === '0' || key === 'f' || key === 'F') {
      event.preventDefault();
      fitNow();
    } else if (key === 'c' || key === 'C') {
      event.preventDefault();
      centerNow();
    } else if (key === 'Escape') {
      event.preventDefault();
      selectNode(null);
    } else if (key === 'ArrowRight' || key === 'ArrowDown' || key === 'Home') {
      var first = layout.order[0];
      if (!first) return;
      event.preventDefault();
      var element = nodeRefs.current[first];
      if (element && typeof element.focus === 'function') {
        try { element.focus(); } catch (error) { /* focus is best effort */ }
      }
    }
  }

  function handlePointerDown(event) {
    if (!event) return;
    if (event.pointerType === 'touch') return;
    if (event.pointerType === 'mouse' && event.button !== 0) return;
    var target = event.target;
    if (target && typeof target.closest === 'function' && target.closest('[data-topo-node]')) return;
    dragRef.current = { x: event.clientX, y: event.clientY, vx: viewRef.current.x, vy: viewRef.current.y };
    setDragging(true);
    if (event.currentTarget && event.currentTarget.setPointerCapture && event.pointerId !== undefined) {
      try { event.currentTarget.setPointerCapture(event.pointerId); } catch (error) { /* capture optional */ }
    }
  }

  function handlePointerMove(event) {
    var drag = dragRef.current;
    if (!drag || !event) return;
    interactedRef.current = true;
    scheduleView({
      k: viewRef.current.k,
      x: drag.vx + (event.clientX - drag.x),
      y: drag.vy + (event.clientY - drag.y)
    });
  }

  function handlePointerUp(event) {
    if (!dragRef.current) return;
    dragRef.current = null;
    setDragging(false);
    if (event && event.currentTarget && event.currentTarget.releasePointerCapture && event.pointerId !== undefined) {
      try { event.currentTarget.releasePointerCapture(event.pointerId); } catch (error) { /* capture optional */ }
    }
  }

  /* Minimap navigation: click or drag the viewport to re-centre the world view. */
  function miniCenterAt(event) {
    if (!event) return;
    var element = event.currentTarget;
    var rect = element && typeof element.getBoundingClientRect === 'function'
      ? element.getBoundingClientRect()
      : { left: 0, top: 0, width: TOPO_MINIMAP_W, height: TOPO_MINIMAP_H };
    var px = ((event.clientX || 0) - (rect.left || 0)) / Math.max(1, rect.width || TOPO_MINIMAP_W);
    var py = ((event.clientY || 0) - (rect.top || 0)) / Math.max(1, rect.height || TOPO_MINIMAP_H);
    var clampX = topoClamp(px, 0, 1);
    var clampY = topoClamp(py, 0, 1);
    var worldX = layout.bounds.minX + clampX * layout.bounds.width;
    var worldY = layout.bounds.minY + clampY * layout.bounds.height;
    var box = sizeRef.current || { w: 820, h: 300 };
    var k = viewRef.current.k;
    interactedRef.current = true;
    scheduleView({
      k: k,
      x: (box.w || 820) / 2 - worldX * k,
      y: (box.h || 300) / 2 - worldY * k
    });
  }

  function handleMiniDown(event) {
    if (!event) return;
    if (typeof event.stopPropagation === 'function') event.stopPropagation();
    if (typeof event.preventDefault === 'function') event.preventDefault();
    miniDragRef.current = true;
    setMiniDragging(true);
    if (event.currentTarget && event.currentTarget.setPointerCapture && event.pointerId !== undefined) {
      try { event.currentTarget.setPointerCapture(event.pointerId); } catch (error) { /* capture optional */ }
    }
    miniCenterAt(event);
  }

  function handleMiniMove(event) {
    if (!miniDragRef.current || !event) return;
    if (typeof event.preventDefault === 'function') event.preventDefault();
    miniCenterAt(event);
  }

  function handleMiniUp(event) {
    if (!miniDragRef.current) return;
    miniDragRef.current = null;
    setMiniDragging(false);
    if (event && event.currentTarget && event.currentTarget.releasePointerCapture && event.pointerId !== undefined) {
      try { event.currentTarget.releasePointerCapture(event.pointerId); } catch (error) { /* capture optional */ }
    }
  }

  React.useEffect(function () {
    var element = stageRef.current;
    if (!element || typeof element.getBoundingClientRect !== 'function') return undefined;
    function measure() {
      if (!element || typeof element.getBoundingClientRect !== 'function') return;
      var rect = element.getBoundingClientRect();
      var w = Math.max(280, Math.round(rect.width));
      var h = Math.max(230, Math.round(rect.height));
      setSize(function (previous) {
        return previous.w === w && previous.h === h ? previous : { w: w, h: h };
      });
    }
    measure();
    var observer = null;
    if (typeof ResizeObserver !== 'undefined') {
      observer = new ResizeObserver(measure);
      observer.observe(element);
    } else if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('resize', measure);
    }
    return function () {
      if (observer) observer.disconnect();
      else if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
        window.removeEventListener('resize', measure);
      }
    };
  }, []);

  React.useEffect(function () {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return undefined;
    var query = null;
    try { query = window.matchMedia('(prefers-reduced-motion: reduce)'); } catch (error) { return undefined; }
    if (!query) return undefined;
    function update() { setReduced(Boolean(query.matches)); }
    update();
    if (typeof query.addEventListener === 'function') {
      query.addEventListener('change', update);
      return function () { query.removeEventListener('change', update); };
    }
    if (typeof query.addListener === 'function') {
      query.addListener(update);
      return function () { query.removeListener(update); };
    }
    return undefined;
  }, []);

  /* Fit once on mount and after a deliberate node-set change, never after the
     operator has panned or zoomed. */
  React.useEffect(function () {
    if (!layout.nodes.length) return;
    if (interactedRef.current) return;
    var key = layout.key + '@' + size.w + 'x' + size.h;
    if (fittedRef.current === key) return;
    fittedRef.current = key;
    setView(defaultTopologyView(sizeRef.current, topoExplicitBounds(layout)));
  }, [layout.key, size.w, size.h]);

  React.useEffect(function () {
    return function () {
      if (rafRef.current && typeof window !== 'undefined' && typeof window.cancelAnimationFrame === 'function') {
        window.cancelAnimationFrame(rafRef.current);
        rafRef.current = 0;
      }
    };
  }, []);

  var uid = uidRef.current;
  var title = topoT(lang, 'topology.title', 'Target topology', null, translate);
  var hasNodes = model.nodes.length > 1;
  var zoomPercent = Math.round(view.k * 100) + '%';

  var severityCounts = model.severityCounts || {};
  var severityTotal = 0;
  TOPO_SEV_ORDER.forEach(function (id) { severityTotal += Number(severityCounts[id] || 0); });
  var barSegments = TOPO_SEV_ORDER.map(function (id) {
    var count = Number(severityCounts[id] || 0);
    if (!count) return null;
    return h('span', {
      key: 'bar-' + id,
      className: 'rt-topo-bar',
      'data-topo-bar': id,
      style: {
        flexGrow: count,
        background: TOPO_SEV_TOKEN[id]
      },
      title: topoSevLabel(lang, id, translate) + ': ' + String(count)
    });
  });
  var barLabel = TOPO_SEV_ORDER.map(function (id) {
    return topoSevLabel(lang, id, translate) + ' ' + String(severityCounts[id] || 0);
  }).join(', ');

  var toolbar = h('div', {
    className: 'rt-topo-toolbar',
    key: 'toolbar',
    role: 'toolbar',
    'aria-label': title
  },
    h('div', { className: 'rt-topo-title' },
      h('span', { key: 'label' }, title),
      h('span', { className: 'rt-topo-count', key: 'count' },
        String(layout.nodes.length) + ' \u00b7 ' + String(layout.edges.length))
    ),
    hasNodes && severityTotal ? h('div', {
      key: 'bars',
      className: 'rt-topo-bars',
      role: 'img',
      'aria-label': barLabel
    }, barSegments) : null,
    selectedItem ? h('span', {
      className: 'rt-topo-selected',
      key: 'selected',
      title: topoText(selectedItem.title)
    }, topoTypeLabel(lang, selectedItem.type, translate) + ': ' + topoTruncate(selectedItem.title, 28)) : null,
    h('div', { className: 'rt-topo-controls', key: 'controls' },
      h('button', {
        type: 'button',
        className: 'rt-topo-btn',
        key: 'out',
        disabled: !hasNodes,
        'aria-label': topoT(lang, 'topology.zoomOut', 'Zoom out', null, translate),
        title: topoT(lang, 'topology.zoomOut', 'Zoom out', null, translate),
        onClick: function () { zoomFromCenter(1 / 1.2); }
      }, '\u2212'),
      h('span', { className: 'rt-topo-zoom', key: 'zoom', 'aria-label': zoomPercent }, zoomPercent),
      h('button', {
        type: 'button',
        className: 'rt-topo-btn',
        key: 'in',
        disabled: !hasNodes,
        'aria-label': topoT(lang, 'topology.zoomIn', 'Zoom in', null, translate),
        title: topoT(lang, 'topology.zoomIn', 'Zoom in', null, translate),
        onClick: function () { zoomFromCenter(1.2); }
      }, '+'),
      h('button', {
        type: 'button',
        className: 'rt-topo-btn',
        key: 'fit',
        disabled: !hasNodes,
        'aria-label': topoT(lang, 'topology.fit', 'Fit', null, translate),
        title: topoT(lang, 'topology.fit', 'Fit', null, translate),
        onClick: fitNow
      }, topoT(lang, 'topology.fit', 'Fit', null, translate)),
      h('button', {
        type: 'button',
        className: 'rt-topo-btn',
        key: 'center',
        disabled: !hasNodes,
        'aria-label': topoT(lang, 'topology.center', 'Center', null, translate),
        title: topoT(lang, 'topology.center', 'Center', null, translate),
        onClick: centerNow
      }, topoT(lang, 'topology.center', 'Center', null, translate)),
      h('button', {
        type: 'button',
        className: 'rt-topo-btn',
        key: 'reset',
        disabled: !hasNodes,
        'aria-label': topoT(lang, 'topology.reset', 'Reset zoom', null, translate),
        title: topoT(lang, 'topology.reset', 'Reset zoom', null, translate),
        onClick: resetNow
      }, topoT(lang, 'topology.reset', 'Reset', null, translate)),
      h('button', {
        type: 'button',
        className: 'rt-topo-btn',
        key: 'legend',
        disabled: !hasNodes,
        'aria-expanded': legendOpen ? 'true' : 'false',
        'aria-controls': uid + '-legend',
        'aria-label': topoT(lang, 'topology.legend', 'Legend', null, translate),
        title: topoT(lang, 'topology.legend', 'Legend', null, translate),
        onClick: function () { setLegendOpen(function (value) { return !value; }); }
      }, topoT(lang, 'topology.legend', 'Legend', null, translate))
    )
  );

  var stageChildren = [];
  if (!hasNodes) {
    stageChildren.push(h('div', { className: 'rt-topo-empty', key: 'empty', role: 'status' },
      h('svg', { width: 54, height: 54, viewBox: '0 0 54 54', 'aria-hidden': 'true', key: 'art' },
        h('circle', { cx: 27, cy: 27, r: 19, fill: 'none', stroke: TOPO_NODE_BORDER, strokeWidth: 1.5, strokeDasharray: '3 5' }),
        h('circle', { cx: 16, cy: 27, r: 3.5, fill: TOPO_TYPE_COLOR.asset }),
        h('circle', { cx: 38, cy: 18, r: 3.5, fill: TOPO_TYPE_COLOR.service }),
        h('circle', { cx: 38, cy: 36, r: 3.5, fill: TOPO_SEV_TOKEN.high })
      ),
      h('strong', { className: 'rt-topo-empty-title', key: 'title' },
        topoT(lang, 'topology.empty', 'No topology yet', null, translate)),
      h('p', { className: 'rt-topo-empty-hint', key: 'hint' },
        topoT(lang, 'topology.emptyHint', 'Add scope targets or run recon to map hosts, services and findings here.', null, translate))
    ));
  } else {
    var defs = h('defs', { key: 'defs' },
      TOPO_EDGE_KINDS.map(function (kind) {
        var style = TOPO_EDGE_STYLE[kind];
        if (!style.arrow) return null;
        return h('marker', {
          key: kind,
          id: uid + '-arrow-' + kind,
          viewBox: '0 0 10 10',
          refX: 9,
          refY: 5,
          markerWidth: 6,
          markerHeight: 6,
          orient: 'auto'
        }, h('path', { d: 'M 0 0 L 10 5 L 0 10 z', fill: style.color }));
      })
    );

    var clusterEls = layout.clusters.map(function (cluster) {
      var folded = Boolean(cluster.folded);
      var buttonLabel = folded
        ? topoT(lang, 'topology.expandCluster', 'Expand cluster', null, translate)
        : topoT(lang, 'topology.collapseCluster', 'Collapse cluster', null, translate);
      var buttonX = cluster.x + cluster.w - 28;
      var buttonY = cluster.y + 4;
      return h('g', {
        key: 'cluster-' + cluster.id,
        className: 'rt-topo-cluster',
        'data-topo-cluster': cluster.id,
        'data-topo-cluster-folded': folded ? 'true' : 'false'
      },
        h('rect', {
          x: cluster.x,
          y: cluster.y,
          width: cluster.w,
          height: cluster.h,
          rx: 16,
          fill: 'var(--dsw-alias-bg-layer-1, transparent)',
          fillOpacity: 0.36,
          stroke: 'var(--dsw-alias-border-l1, currentColor)',
          strokeDasharray: '4 6'
        }),
        h('text', {
          x: cluster.x + 12,
          y: cluster.y + cluster.h - 9,
          fill: TOPO_FAINT,
          fontSize: 9,
          'aria-hidden': 'true'
        }, String(cluster.total) + ' ' + topoT(lang, 'topology.nodesShort', 'nodes', null, translate)
          + (cluster.hidden ? ' \u00b7 +' + String(cluster.hidden) : '')),
        folded ? h('text', {
          x: cluster.x + cluster.w / 2,
          y: cluster.y + cluster.h - 9,
          fill: TOPO_MUTED,
          fontSize: 9,
          textAnchor: 'middle',
          'aria-hidden': 'true'
        }, topoT(lang, 'topology.collapsed', 'collapsed', null, translate)) : null,
        h('g', {
          key: 'toggle',
          className: 'rt-topo-cluster-toggle',
          role: 'button',
          tabIndex: 0,
          'aria-label': buttonLabel + ': ' + topoText(cluster.title),
          'aria-expanded': folded ? 'false' : 'true',
          onClick: function (event) {
            if (event && typeof event.stopPropagation === 'function') event.stopPropagation();
            toggleCluster(cluster.id);
          },
          onKeyDown: function (event) {
            if (!event) return;
            if (event.key === 'Enter' || event.key === ' ' || event.key === 'Spacebar') {
              if (typeof event.preventDefault === 'function') event.preventDefault();
              if (typeof event.stopPropagation === 'function') event.stopPropagation();
              toggleCluster(cluster.id);
            }
          }
        },
          h('rect', {
            x: buttonX,
            y: buttonY,
            width: 20,
            height: 20,
            rx: 6,
            fill: 'var(--dsw-alias-bg-layer-1, transparent)',
            stroke: 'var(--dsw-alias-border-l2, currentColor)'
          }),
          h('text', {
            x: buttonX + 10,
            y: buttonY + 14,
            textAnchor: 'middle',
            fill: TOPO_MUTED,
            fontSize: 12,
            fontWeight: 700
          }, folded ? '+' : '\u2212')
        )
      );
    });

    var edgeEls = layout.edges.map(function (edge) {
      return topoEdgeElement(edge, {
        h: h,
        lang: lang,
        translate: translate,
        uid: uid,
        activeId: activeId
      });
    });

    var nodeEls = layout.nodes.map(function (item) {
      return topoNodeElement(item, {
        h: h,
        lang: lang,
        translate: translate,
        selectedId: selectedId,
        activeId: activeId,
        neighbors: neighbors,
        nodeRefs: nodeRefs,
        onSelect: selectNode,
        onHover: setHoverId,
        onNodeKeyDown: handleNodeKeyDown
      });
    });

    var instructionsId = uid + '-instructions';
    var instructions = topoT(
      lang,
      'topology.instructions',
      'Use arrow keys to move between nodes, Enter to select, plus and minus to zoom, zero to fit, C to center.',
      null,
      translate
    );
    stageChildren.push(h('span', { key: 'instructions', id: instructionsId, className: 'rt-topo-sr-only' }, instructions));
    stageChildren.push(h('svg', {
      key: 'svg',
      ref: function (element) { /* the stage div is measured; keep the ref contract simple */ },
      className: 'rt-topo-svg' + (dragging ? ' rt-topo-panning' : ''),
      viewBox: '0 0 ' + String(Math.max(1, Math.round(size.w))) + ' ' + String(Math.max(1, Math.round(size.h))),
      preserveAspectRatio: 'xMidYMid meet',
      role: 'application',
      'aria-label': title,
      'aria-describedby': instructionsId,
      'aria-keyshortcuts': 'ArrowUp ArrowDown ArrowLeft ArrowRight Enter Escape + - 0 C',
      tabIndex: 0,
      onPointerDown: handlePointerDown,
      onPointerMove: handlePointerMove,
      onPointerUp: handlePointerUp,
      onPointerCancel: handlePointerUp,
      onKeyDown: handleSvgKeyDown
    },
      defs,
      h('g', {
        key: 'world',
        transform: 'translate(' + topoRound(view.x) + ' ' + topoRound(view.y) + ') scale(' + view.k.toFixed(4) + ')'
      },
        clusterEls,
        edgeEls,
        nodeEls
      )
    ));

    if (legendOpen) {
      var legendRows = [];
      legendRows.push(h('span', { className: 'rt-topo-legend-title', key: 'types-title' },
        topoT(lang, 'topology.types', 'Node types', null, translate)));
      ['target', 'asset', 'service', 'finding'].forEach(function (type) {
        var count = Number((model.byType && model.byType[type]) || 0);
        legendRows.push(h('span', { className: 'rt-topo-legend-row', key: 'type-' + type },
          h('i', {
            style: {
              width: 8,
              height: 8,
              borderRadius: 2,
              background: type === 'finding' ? TOPO_SEV_TOKEN.high : TOPO_TYPE_COLOR[type],
              display: 'inline-block'
            }
          }),
          topoTypeLabel(lang, type, translate) + (count ? ' ' + String(count) : '')
        ));
      });
      legendRows.push(h('span', { className: 'rt-topo-legend-title', key: 'sev-title' },
        topoT(lang, 'topology.severityLabel', 'Severity', null, translate)));
      TOPO_SEV_ORDER.forEach(function (id) {
        var count = Number(severityCounts[id] || 0);
        legendRows.push(h('span', { className: 'rt-topo-legend-row', key: 'sev-' + id },
          h('i', { style: { width: 8, height: 8, borderRadius: 999, background: TOPO_SEV_TOKEN[id], display: 'inline-block' } }),
          topoSevLabel(lang, id, translate) + (count ? ' ' + String(count) : '')
        ));
      });
      legendRows.push(h('span', { className: 'rt-topo-legend-title', key: 'edge-title' },
        topoT(lang, 'topology.edgeLabel', 'Relations', null, translate)));
      TOPO_EDGE_KINDS.forEach(function (kind) {
        var style = TOPO_EDGE_STYLE[kind];
        legendRows.push(h('span', { className: 'rt-topo-legend-row', key: 'edge-' + kind },
          h('i', {
            className: 'rt-topo-legend-line',
            style: { borderTopColor: style.color, borderTopStyle: style.dash ? 'dashed' : 'solid' }
          }),
          topoEdgeLabel(lang, kind, translate)
        ));
      });
      stageChildren.push(h('div', {
        className: 'rt-topo-legend',
        key: 'legend',
        id: uid + '-legend',
        role: 'group',
        'aria-label': topoT(lang, 'topology.legend', 'Legend', null, translate)
      }, legendRows));
    }

    if (layout.nodes.length >= TOPO_MINIMAP_NODES) {
      var mmW = TOPO_MINIMAP_W;
      var mmH = TOPO_MINIMAP_H;
      var mmX = Math.max(8, size.w - mmW - 10);
      var mmY = Math.max(8, size.h - mmH - 10);
      var mmScale = Math.min(mmW / Math.max(1, layout.bounds.width), mmH / Math.max(1, layout.bounds.height));
      var mmOX = mmX + (mmW - layout.bounds.width * mmScale) / 2;
      var mmOY = mmY + (mmH - layout.bounds.height * mmScale) / 2;
      var miniClipId = uid + '-mmclip';
      var miniNodes = layout.nodes.map(function (item) {
        return h('rect', {
          key: 'mm-' + item.id,
          x: topoRound(mmOX + (item.x - layout.bounds.minX) * mmScale),
          y: topoRound(mmOY + (item.y - layout.bounds.minY) * mmScale),
          width: Math.max(1, topoRound(item.w * mmScale)),
          height: Math.max(1, topoRound(item.h * mmScale)),
          rx: 1,
          fill: topoSeverity(item).color,
          opacity: 0.75
        });
      });
      var viewWorldX = (-view.x) / view.k;
      var viewWorldY = (-view.y) / view.k;
      var viewWorldW = size.w / view.k;
      var viewWorldH = size.h / view.k;
      var vx0 = Math.max(layout.bounds.minX, viewWorldX);
      var vy0 = Math.max(layout.bounds.minY, viewWorldY);
      var vx1 = Math.min(layout.bounds.minX + layout.bounds.width, viewWorldX + viewWorldW);
      var vy1 = Math.min(layout.bounds.minY + layout.bounds.height, viewWorldY + viewWorldH);
      var viewRect = vx1 > vx0 && vy1 > vy0 ? h('rect', {
        key: 'viewport',
        x: topoRound(mmOX + (vx0 - layout.bounds.minX) * mmScale),
        y: topoRound(mmOY + (vy0 - layout.bounds.minY) * mmScale),
        width: Math.max(2, topoRound((vx1 - vx0) * mmScale)),
        height: Math.max(2, topoRound((vy1 - vy0) * mmScale)),
        rx: 2,
        fill: 'none',
        stroke: TOPO_ACCENT,
        strokeWidth: 1.2
      }) : null;
      stageChildren.push(h('svg', {
        key: 'minimap',
        className: 'rt-topo-minimap' + (miniDragging ? ' rt-topo-minimap-drag' : ''),
        role: 'button',
        tabIndex: 0,
        'aria-label': topoT(lang, 'topology.minimap', 'Minimap: click or drag to navigate', null, translate),
        width: mmW,
        height: mmH,
        viewBox: '0 0 ' + mmW + ' ' + mmH,
        style: { position: 'absolute', right: 8, bottom: 8 },
        onPointerDown: handleMiniDown,
        onPointerMove: handleMiniMove,
        onPointerUp: handleMiniUp,
        onPointerCancel: handleMiniUp,
        onKeyDown: function (event) {
          if (!event) return;
          if (event.key === 'Enter' || event.key === ' ' || event.key === 'Spacebar') {
            if (typeof event.preventDefault === 'function') event.preventDefault();
            centerNow();
          }
        }
      },
        h('defs', { key: 'defs' },
          h('clipPath', { id: miniClipId, key: 'clip' },
            h('rect', { x: 0, y: 0, width: mmW, height: mmH, rx: 6 }))
        ),
        h('rect', { x: 0, y: 0, width: mmW, height: mmH, rx: 6, fill: 'var(--dsw-alias-bg-layer-1, transparent)', stroke: 'var(--dsw-alias-border-l2, currentColor)', opacity: 0.9 }),
        h('g', { key: 'nodes', clipPath: 'url(#' + miniClipId + ')' }, miniNodes),
        viewRect
      ));
    }
  }

  return h('div', {
    className: 'rt-topo-root' + (reduced ? ' rt-topo-no-motion' : ''),
    'data-rt-topology': 'target',
    style: {
      width: '100%',
      maxWidth: '100%',
      minWidth: 0,
      height: 'clamp(320px, calc(100vh - 360px), 560px)',
      minHeight: 320,
      maxHeight: 560,
      boxSizing: 'border-box',
      overflow: 'hidden'
    }
  },
    h(TopologyStyles, { key: 'styles' }),
    toolbar,
    h('div', {
      className: 'rt-topo-stage',
      key: 'stage',
      ref: stageRef,
      style: { position: 'relative', flex: '1 1 auto', minHeight: 0, overflow: 'hidden' }
    }, stageChildren)
  );
}

RT.components = RT.components || {};
RT.topologyModel = {
  build: buildTopology,
  layout: layoutTopology,
  severity: topoSeverity,
  fitView: fitTopologyView,
  defaultView: defaultTopologyView,
  centerView: centerTopologyView,
  fitBounds: topoExplicitBounds,
  neighborNode: topoNeighborNode,
  neighborIds: topoNeighborIds,
  truncate: topoTruncate,
  wrapLines: topoWrapLines,
  snapshotSignature: topoSnapshotSignature,
  edgeKinds: TOPO_EDGE_KINDS,
  constants: {
    maxNodes: TOPO_MAX_NODES,
    maxEdges: TOPO_MAX_EDGES,
    maxChildren: TOPO_MAX_CHILDREN,
    nodeWidth: TOPO_NODE_W,
    nodeHeight: TOPO_NODE_H,
    grid: TOPO_GRID,
    minZoom: TOPO_MIN_K,
    maxZoom: TOPO_MAX_K,
    fitMinZoom: TOPO_FIT_MIN_K,
    minimapWidth: TOPO_MINIMAP_W,
    minimapHeight: TOPO_MINIMAP_H,
    minimapNodes: TOPO_MINIMAP_NODES
  }
};
RT.components.Topology = Topology;

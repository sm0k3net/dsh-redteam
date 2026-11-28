/* Flow graph */
/* Layered left-to-right DAG for an engagement: Goal -> Intent -> Fact -> Finding -> Asset.
   This file is concatenated raw inside the plugin client factory, so it contains plain
   function declarations only: no ESM syntax, no CommonJS, and no globals besides the
   shared RT object created in 00-core.js. */

var FlowReact = RT.React;
var FlowH = RT.h || (FlowReact && FlowReact.createElement);

var FLOW_NODE_TYPES = ['goal', 'intent', 'fact', 'finding', 'asset'];
var FLOW_EDGE_KINDS = ['spawns', 'yields', 'derived_from', 'proves', 'parent'];
var FLOW_MAX_NODES = 120;
var FLOW_MAX_EDGES = 500;
var FLOW_NODE_W = 236;
var FLOW_NODE_H = 92;
var FLOW_GAP_X = 52;
var FLOW_GAP_Y = 24;
var FLOW_DENSE_GAP = 24;
var FLOW_PAD = 32;
var FLOW_START_PAD = 14;
var FLOW_HEADER_H = 46;
var FLOW_COL_MAX = 8;
var FLOW_GRID = 8;
var FLOW_RAIL_PAD = 26;
var FLOW_MIN_K = 0.25;
var FLOW_MAX_K = 2;
var FLOW_DEFAULT_K = 0.8;
/* A fit below 0.7 is an overview, not a reading view: "Fit" may go down to the
   absolute floor so the whole five-column graph is reachable, while the default
   camera never drops below FLOW_READABLE_K. */
var FLOW_FIT_MIN_K = 0.25;
var FLOW_READABLE_K = 0.7;
/* Below this pane width even the readable 0.7 camera clips the second column.
   The default view then trades a little readability for a complete Goal/Intent
   pair, but never drops under the narrow floor. */
var FLOW_NARROW_MAX_W = 420;
var FLOW_NARROW_MIN_K = 0.45;
var FLOW_NARROW_GUTTER = 24;
/* Below this pane width five fixed columns cannot be read at a usable scale, so
   the graph switches to the stacked layout: the same Goal -> Asset order, one
   readable section per type. Widening the pane brings the columns back. */
var FLOW_COLUMNS_MIN_W = 760;
var FLOW_STACK_CARD_MIN = 260;
var FLOW_STACK_MAX_COLS = 2;
var FLOW_STACK_GAP = 8;
var FLOW_STACK_PAD = 10;
var FLOW_SEQ = 0;

var FLOW_TYPE_LABEL = {
  goal: 'Goal',
  intent: 'Intent',
  fact: 'Fact',
  finding: 'Finding',
  asset: 'Asset'
};

var FLOW_EDGE_LABEL = {
  spawns: 'Spawns',
  yields: 'Yields',
  derived_from: 'Derived from',
  proves: 'Proves',
  parent: 'Parent'
};

/* Type colours: prefer the panel tokens defined by 00-core, then host alias tokens. */
var FLOW_TYPE_COLOR = {
  goal: 'var(--rt-goal, var(--dsw-alias-state-business-primary, #3b82f6))',
  intent: 'var(--rt-intent, #8b5cf6)',
  fact: 'var(--rt-fact, var(--dsw-alias-state-success-primary, #2f9e6b))',
  finding: 'var(--rt-finding, var(--dsw-alias-state-error-primary, #e5484d))',
  asset: 'var(--rt-asset, var(--dsw-alias-state-warn-primary, #d4a017))'
};

function flowTypeColor(type) {
  try {
    if (RT && typeof RT.typeVar === 'function') {
      var fromCore = RT.typeVar(type);
      if (fromCore) return fromCore;
    }
  } catch (error) {
    /* fall back to the local alias chain */
  }
  return FLOW_TYPE_COLOR[type] || FLOW_TYPE_COLOR.fact;
}

var FLOW_ACCENT = 'var(--rt-accent, var(--dsw-alias-state-business-primary, #3b82f6))';
var FLOW_TEXT = 'var(--dsw-alias-label-primary, currentColor)';
var FLOW_MUTED = 'var(--dsw-alias-label-secondary, currentColor)';
var FLOW_FAINT = 'var(--dsw-alias-label-tertiary, currentColor)';
var FLOW_NODE_BG = 'var(--dsw-alias-card-fill, var(--dsw-alias-bg-layer-1, rgba(127,127,127,.10)))';
var FLOW_NODE_BORDER = 'var(--dsw-alias-border-l4, rgba(127,127,127,.48))';
var FLOW_LABEL_BG = 'var(--dsw-alias-bg-layer-2, rgba(127,127,127,.18))';
var FLOW_SEV_ERROR = 'var(--rt-critical, var(--dsw-alias-state-error-primary, #e5484d))';
var FLOW_SEV_WARN = 'var(--rt-high, var(--dsw-alias-state-warn-primary, #e07a36))';
var FLOW_SEV_AMBER = 'var(--rt-medium, var(--dsw-alias-state-warn-secondary, #d4a017))';
var FLOW_SEV_LOW = 'var(--rt-low, var(--dsw-alias-link, #3b82c4))';
var FLOW_SEV_NONE = 'var(--dsw-alias-label-secondary, #8a8f98)';

/* CVSS v3.1 bands. `min` is inclusive; the low band starts just above zero. */
var FLOW_SEV_BANDS = [
  { id: 'critical', min: 9, color: FLOW_SEV_ERROR, fill: 'rgba(229,72,77,.20)' },
  { id: 'high', min: 7, color: FLOW_SEV_WARN, fill: 'rgba(224,122,54,.20)' },
  { id: 'medium', min: 4, color: FLOW_SEV_AMBER, fill: 'rgba(212,160,23,.22)' },
  { id: 'low', min: 0.0001, color: FLOW_SEV_LOW, fill: 'rgba(59,130,196,.20)' },
  { id: 'none', min: -1, color: FLOW_SEV_NONE, fill: 'rgba(138,143,152,.18)' }
];

/* Edge visual language. The stroke pattern is distinct for every kind so meaning is not
   carried by colour alone. */
var FLOW_EDGE_STYLES = {
  spawns: { color: FLOW_FAINT, sw: 1.5, dash: null, arrow: false },
  yields: { color: FLOW_MUTED, sw: 1.5, dash: null, arrow: true },
  derived_from: { color: FLOW_FAINT, sw: 1.5, dash: '4 4', arrow: true },
  proves: { color: FLOW_ACCENT, sw: 1.5, dash: null, arrow: true },
  parent: { color: 'var(--dsw-alias-border-l3, rgba(127,127,127,.45))', sw: 1.5, dash: '2 4', arrow: false }
};

/* Status is a second, colour-independent signal: the dot is backed by the text
   label in every card footer, so colour-blind operators keep the state. */
var FLOW_STATUS_COLOR = {
  verified: 'var(--dsw-alias-state-success-primary, #2f9e6b)',
  exploited: 'var(--dsw-alias-state-success-primary, #2f9e6b)',
  reported: 'var(--dsw-alias-state-business-primary, #3b82f6)',
  promoted: 'var(--dsw-alias-state-business-primary, #3b82f6)',
  open: 'var(--dsw-alias-label-secondary, #8a8f98)',
  discovered: 'var(--dsw-alias-label-secondary, #8a8f98)',
  observed: 'var(--dsw-alias-label-secondary, #8a8f98)',
  pending: 'var(--dsw-alias-state-warn-primary, #e07a36)',
  running: 'var(--dsw-alias-state-warn-primary, #e07a36)',
  failed: 'var(--dsw-alias-state-error-primary, #e5484d)',
  denied: 'var(--dsw-alias-state-error-primary, #e5484d)'
};

/* Phase tint bands stay subtle; the exact hue is theme-driven and never the only
   cue because the phase name is also printed on every card. */
var FLOW_PHASE_TINT = {
  'pre-engagement': 'var(--dsw-alias-label-tertiary, #8a8f98)',
  recon: 'var(--dsw-alias-state-business-primary, #3b82f6)',
  enumeration: 'var(--rt-intent, #8b5cf6)',
  'vulnerability-analysis': 'var(--dsw-alias-state-warn-secondary, #d4a017)',
  exploitation: 'var(--rt-critical, #e5484d)',
  'privilege-escalation': 'var(--dsw-alias-state-warn-primary, #e07a36)',
  'lateral-movement': 'var(--dsw-alias-state-warn-primary, #e07a36)',
  'post-exploitation': 'var(--dsw-alias-state-error-primary, #e5484d)',
  reporting: 'var(--dsw-alias-state-success-primary, #2f9e6b)'
};

/* ------------------------------------------------------------------ text helpers */

function flowClamp(value, min, max) {
  var n = Number(value);
  if (isNaN(n)) return min;
  return n < min ? min : (n > max ? max : n);
}

function flowSnap(value, grid) {
  var step = grid || FLOW_GRID;
  return Math.round(Number(value) / step) * step;
}

function flowStatusColor(status) {
  return FLOW_STATUS_COLOR[String(status || '').toLowerCase()] || 'var(--dsw-alias-label-tertiary, #8a8f98)';
}

function flowPhaseTint(phase) {
  return FLOW_PHASE_TINT[String(phase || '')] || 'var(--dsw-alias-label-tertiary, #8a8f98)';
}

/* Orthogonal routing with 6px rounded corners: text lanes stay free of the
   diagonal crossings a bezier produces in a five-column DAG. */
var FLOW_CORNER_R = 6;

function flowRoundedPath(points, radius) {
  var pts = points || [];
  if (!pts.length) return '';
  var r = radius === undefined ? FLOW_CORNER_R : radius;
  var d = 'M ' + flowRound(pts[0][0]) + ' ' + flowRound(pts[0][1]);
  for (var i = 1; i < pts.length - 1; i += 1) {
    var prev = pts[i - 1];
    var cur = pts[i];
    var next = pts[i + 1];
    var d1 = Math.hypot(cur[0] - prev[0], cur[1] - prev[1]);
    var d2 = Math.hypot(next[0] - cur[0], next[1] - cur[1]);
    var rr = Math.min(r, d1 / 2, d2 / 2);
    if (rr < 0.5) {
      d += ' L ' + flowRound(cur[0]) + ' ' + flowRound(cur[1]);
      continue;
    }
    var ax = cur[0] + ((prev[0] - cur[0]) / (d1 || 1)) * rr;
    var ay = cur[1] + ((prev[1] - cur[1]) / (d1 || 1)) * rr;
    var bx = cur[0] + ((next[0] - cur[0]) / (d2 || 1)) * rr;
    var by = cur[1] + ((next[1] - cur[1]) / (d2 || 1)) * rr;
    d += ' L ' + flowRound(ax) + ' ' + flowRound(ay) +
      ' Q ' + flowRound(cur[0]) + ' ' + flowRound(cur[1]) + ' ' + flowRound(bx) + ' ' + flowRound(by);
  }
  var last = pts[pts.length - 1];
  d += ' L ' + flowRound(last[0]) + ' ' + flowRound(last[1]);
  return d;
}

function flowOrthogonalGeometry(from, to, laneX, railY) {
  var fcx = from.x + from.w / 2;
  var fcy = from.y + from.h / 2;
  var tcx = to.x + to.w / 2;
  var tcy = to.y + to.h / 2;
  var forward = to.x >= from.x + from.w - 1;
  if (forward) {
    var fx = from.x + from.w;
    var tx = to.x;
    var lane = typeof laneX === 'number' && isFinite(laneX) ? laneX : (fx + tx) / 2;
    if (Math.abs(fcy - tcy) < 1) {
      return { d: flowRoundedPath([[fx, fcy], [tx, tcy]]), mx: (fx + tx) / 2, my: fcy };
    }
    return {
      d: flowRoundedPath([[fx, fcy], [lane, fcy], [lane, tcy], [tx, tcy]]),
      mx: lane,
      my: (fcy + tcy) / 2
    };
  }
  // Backward and same-column edges use the bottom rail so they never cut
  // through card bodies.
  var rail = typeof railY === 'number' && isFinite(railY) ? railY : Math.max(from.y + from.h, to.y + to.h) + FLOW_RAIL_PAD;
  var sy = from.y + from.h;
  var ey = to.y + to.h;
  return {
    d: flowRoundedPath([[fcx, sy], [fcx, rail], [tcx, rail], [tcx, ey]]),
    mx: (fcx + tcx) / 2,
    my: rail
  };
}

function flowFill(text, vars) {
  if (!vars) return text;
  return String(text).replace(/\{(\w+)\}/g, function (match, key) {
    var value = vars[key];
    return value === null || value === undefined ? match : String(value);
  });
}

/* RT.t handles en/ru; the local fallback guarantees that a missing key never leaks a raw
   key name into the UI. */
function flowT(lang, key, fallback, vars) {
  var value = null;
  try {
    if (RT && typeof RT.t === 'function') value = RT.t(lang, key, vars);
  } catch (error) {
    value = null;
  }
  if (value === null || value === undefined || value === '' || value === key) value = fallback;
  value = String(value);
  return vars ? flowFill(value, vars) : value;
}

function flowHumanize(value) {
  if (value === null || value === undefined) return '';
  var text = String(value).replace(/[_-]+/g, ' ').trim();
  if (!text) return '';
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function flowNumText(value) {
  if (value === null || value === undefined || value === '') return '';
  var num = Number(value);
  if (isNaN(num)) return String(value);
  var rounded = Math.round(num * 10) / 10;
  return rounded === Math.floor(rounded) ? String(Math.round(rounded)) : rounded.toFixed(1);
}

function flowTypeLabel(lang, type) {
  if (FLOW_NODE_TYPES.indexOf(type) >= 0) {
    return flowT(lang, 'flow.node.' + type, FLOW_TYPE_LABEL[type] || flowHumanize(type));
  }
  return flowHumanize(type) || FLOW_TYPE_LABEL.fact;
}

function flowEdgeLabel(lang, kind) {
  var known = FLOW_EDGE_KINDS.indexOf(kind) >= 0 ? kind : 'parent';
  return flowT(lang, 'flow.edge.' + known, FLOW_EDGE_LABEL[known]);
}

function flowTime(node) {
  var raw = node && (node.createdAt || node.updatedAt);
  if (!raw) return 0;
  var parsed = Date.parse(raw);
  return isNaN(parsed) ? 0 : parsed;
}

function flowCompareNodes(a, b) {
  var diff = flowTime(a) - flowTime(b);
  if (diff !== 0) return diff;
  return String(a && a.id || '').localeCompare(String(b && b.id || ''));
}

function flowNewestFirst(a, b) {
  var diff = flowTime(b) - flowTime(a);
  if (diff !== 0) return diff;
  return String(b && b.id || '').localeCompare(String(a && a.id || ''));
}

function flowTimeText(iso) {
  if (!iso) return '\u2014';
  try {
    if (RT.fmt && typeof RT.fmt.time === 'function') {
      var formatted = RT.fmt.time(iso);
      if (formatted) return String(formatted);
    }
  } catch (error) {
    /* fall through to the local formatter */
  }
  try {
    var date = new Date(iso);
    if (!isNaN(date.getTime())) {
      return date.toISOString().replace('T', ' ').slice(0, 16) + 'Z';
    }
  } catch (error2) {
    /* ignore */
  }
  return String(iso);
}

function flowDurationText(ms) {
  if (ms === null || ms === undefined || ms === '') return '\u2014';
  var value = Number(ms);
  if (isNaN(value)) return String(ms);
  try {
    if (RT.fmt && typeof RT.fmt.duration === 'function') {
      var formatted = RT.fmt.duration(value);
      if (formatted) return String(formatted);
    }
  } catch (error) {
    /* fall through */
  }
  return Math.round(value) + ' ms';
}

function flowShortId(id) {
  if (id === null || id === undefined || id === '') return '';
  try {
    if (RT.fmt && typeof RT.fmt.shortId === 'function') {
      var short = RT.fmt.shortId(id);
      if (short) return String(short);
    }
  } catch (error) {
    /* fall through */
  }
  var text = String(id);
  return text.length > 12 ? text.slice(0, 10) + '\u2026' : text;
}

function flowTruncateText(value, limit) {
  if (value === null || value === undefined) return '';
  var text = String(value);
  if (text.length <= limit) return text;
  return text.slice(0, limit) + '\u2026';
}

function flowListValue(value) {
  if (value === null || value === undefined || value === '') return '';
  if (Array.isArray(value)) return value.map(String).join(', ');
  return String(value);
}

function flowSafeJson(value) {
  if (value === null || value === undefined) return '{}';
  try {
    var text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
    if (typeof text !== 'string') return '\u2014';
    return text.length > 4000 ? text.slice(0, 4000) + '\u2026' : text;
  } catch (error) {
    return '\u2014';
  }
}

function flowConfidenceText(node) {
  if (!node) return '';
  var raw = node.confidence;
  if (raw === null || raw === undefined || raw === '') return '';
  var num = Number(raw);
  if (isNaN(num)) return String(raw);
  if (num > 0 && num <= 1) num = num * 100;
  return Math.round(num) + '%';
}

function flowPhaseName(snapshot, node, lang) {
  if (!node) return '';
  if (node.phaseName) return String(node.phaseName);
  var phases = (snapshot && snapshot.phases) || [];
  for (var i = 0; i < phases.length; i++) {
    if (phases[i] && phases[i].id === node.phase) {
      var provided = phases[i].name || phases[i].title;
      if (provided) return String(provided);
      break;
    }
  }
  if (node.phase) {
    var translated = flowT(lang, 'phase.' + node.phase, '');
    return translated || flowHumanize(node.phase);
  }
  return '';
}

function flowSeverity(node) {
  if (!node) return null;
  var cvss = null;
  var raw = node.cvss;
  if (raw !== null && raw !== undefined && raw !== '') {
    var parsed = Number(raw);
    if (!isNaN(parsed)) cvss = parsed;
  }
  var sevRaw = node.severity !== null && node.severity !== undefined ? String(node.severity).toLowerCase() : '';
  var band = null;
  if (cvss !== null) {
    for (var i = 0; i < FLOW_SEV_BANDS.length; i++) {
      if (cvss >= FLOW_SEV_BANDS[i].min) {
        band = FLOW_SEV_BANDS[i];
        break;
      }
    }
  } else if (sevRaw) {
    for (var j = 0; j < FLOW_SEV_BANDS.length; j++) {
      var id = FLOW_SEV_BANDS[j].id;
      if (sevRaw === id || (id === 'none' && (sevRaw === 'info' || sevRaw === 'informational'))) {
        band = FLOW_SEV_BANDS[j];
        break;
      }
    }
    if (!band) {
      for (var k = 0; k < FLOW_SEV_BANDS.length; k++) {
        if (sevRaw.indexOf(FLOW_SEV_BANDS[k].id) >= 0) {
          band = FLOW_SEV_BANDS[k];
          break;
        }
      }
    }
  }
  if (!band) return null;
  return {
    id: band.id,
    color: band.color,
    fill: band.fill,
    cvss: cvss,
    text: (cvss !== null ? flowNumText(cvss) + ' ' : '') + band.id
  };
}

function flowWrapText(value, maxChars, maxLines) {
  var text = String(value === null || value === undefined ? '' : value).replace(/\s+/g, ' ').trim();
  if (!text) return [''];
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
    if (cut < Math.floor(limit * 0.5)) cut = limit;
    lines.push(rest.slice(0, cut).replace(/\s+$/, ''));
    rest = rest.slice(cut).replace(/^\s+/, '');
  }
  if (rest && lines.length) {
    var last = lines[lines.length - 1];
    if (last.length >= limit) last = last.slice(0, Math.max(1, limit - 1));
    lines[lines.length - 1] = last + '\u2026';
  }
  return lines;
}

/* ------------------------------------------------------------------ layout */

function flowSignature(nodes, edges) {
  var parts = [];
  for (var i = 0; i < nodes.length; i++) {
    var n = nodes[i];
    if (!n) continue;
    parts.push(n.id, n.type, n.title, n.phase, n.status, n.confidence, n.cvss, n.severity, n.createdAt);
  }
  var out = parts.join('|') + '#';
  var edgeParts = [];
  for (var j = 0; j < edges.length; j++) {
    var e = edges[j];
    if (!e) continue;
    edgeParts.push(e.id, e.from, e.to, e.kind);
  }
  return out + edgeParts.join('|');
}

function flowRound(value) {
  return Math.round(value * 10) / 10;
}

/* Edges are orthogonal: right border of the source, a vertical lane in the
   column gap, then the left border of the target. Back edges use a rail below
   the node area. */
function flowEdgeGeometry(from, to, laneX, railY) {
  return flowOrthogonalGeometry(from, to, laneX, railY);
}

/* Five fixed-width type columns, deterministic createdAt/id ordering, 8px grid
   snapping, a bottom rail for back edges and a per-column collapse above eight
   cards. Layout is pure: the same snapshot and options always produce the same
   coordinates. */
function flowLayout(allNodes, allEdges, dense, options) {
  var source = allNodes || [];
  var edges = allEdges || [];
  var opts = options || {};
  var maxPerColumn = opts.maxPerColumn === 0 ? 0 : (opts.maxPerColumn || FLOW_COL_MAX);
  var gapX = FLOW_GAP_X;
  var gapY = dense ? FLOW_DENSE_GAP : FLOW_GAP_Y;
  var nodeW = FLOW_NODE_W;
  var nodeH = FLOW_NODE_H;

  var nodes = source.filter(Boolean);
  var globalHidden = 0;
  if (nodes.length > FLOW_MAX_NODES) {
    var kept = nodes.slice().sort(flowNewestFirst).slice(0, FLOW_MAX_NODES);
    globalHidden = nodes.length - kept.length;
    nodes = kept;
  }

  var byType = { goal: [], intent: [], fact: [], finding: [], asset: [] };
  var totalsByType = { goal: 0, intent: 0, fact: 0, finding: 0, asset: 0 };
  for (var i = 0; i < nodes.length; i++) {
    var node = nodes[i];
    var type = FLOW_NODE_TYPES.indexOf(node.type) >= 0 ? node.type : 'fact';
    byType[type].push(node);
    totalsByType[type] += 1;
  }
  FLOW_NODE_TYPES.forEach(function (type) {
    byType[type].sort(flowCompareNodes);
  });

  var columnHidden = 0;
  if (maxPerColumn) {
    FLOW_NODE_TYPES.forEach(function (type) {
      if (byType[type].length > maxPerColumn) {
        columnHidden += byType[type].length - maxPerColumn;
        byType[type] = byType[type].slice(byType[type].length - maxPerColumn);
      }
    });
  }

  var heights = {};
  var maxH = 0;
  FLOW_NODE_TYPES.forEach(function (type) {
    var count = byType[type].length;
    var height = count === 0 ? 0 : count * nodeH + (count - 1) * gapY;
    heights[type] = height;
    if (height > maxH) maxH = height;
  });

  var columns = [];
  var outNodes = [];
  var order = [];
  FLOW_NODE_TYPES.forEach(function (type, index) {
    var columnNodes = byType[type];
    var columnHeight = heights[type];
    var startY = flowSnap(FLOW_PAD + FLOW_HEADER_H);
    var x = flowSnap(FLOW_PAD + index * (nodeW + gapX));
    var phaseCount = {};
    var phase = '';
    var phaseBest = 0;
    for (var p = 0; p < columnNodes.length; p += 1) {
      var key = String(columnNodes[p].phase || '');
      if (!key) continue;
      phaseCount[key] = (phaseCount[key] || 0) + 1;
      if (phaseCount[key] > phaseBest) {
        phaseBest = phaseCount[key];
        phase = key;
      }
    }
    columns.push({
      type: type,
      x: x,
      w: nodeW,
      count: columnNodes.length,
      total: totalsByType[type],
      hidden: Math.max(0, totalsByType[type] - columnNodes.length),
      height: columnHeight,
      bodyY: startY,
      bodyH: columnHeight,
      headerY: FLOW_PAD,
      phase: phase,
      phaseCount: phaseBest,
      tint: flowPhaseTint(phase)
    });
    for (var n = 0; n < columnNodes.length; n++) {
      var nodeY = flowSnap(startY + n * (nodeH + gapY));
      outNodes.push({
        node: columnNodes[n],
        type: type,
        x: x,
        y: nodeY,
        w: nodeW,
        h: nodeH,
        col: index,
        phase: columnNodes[n].phase || '',
        tint: flowPhaseTint(columnNodes[n].phase)
      });
      order.push(columnNodes[n].id);
    }
  });

  var byId = {};
  var maxBottom = 0;
  for (var o = 0; o < outNodes.length; o++) {
    byId[outNodes[o].node.id] = outNodes[o];
    if (outNodes[o].y + outNodes[o].h > maxBottom) maxBottom = outNodes[o].y + outNodes[o].h;
  }
  var railY = flowSnap((maxBottom || FLOW_PAD + FLOW_HEADER_H + nodeH) + FLOW_RAIL_PAD);

  var outEdges = [];
  var railUsed = false;
  for (var e = 0; e < edges.length && outEdges.length < FLOW_MAX_EDGES; e++) {
    var edge = edges[e];
    if (!edge) continue;
    var from = byId[edge.from];
    var to = byId[edge.to];
    if (!from || !to || edge.from === edge.to) continue;
    var laneX = null;
    if (to.x >= from.x + from.w) laneX = (from.x + from.w + to.x) / 2;
    else railUsed = true;
    var geometry = flowEdgeGeometry(from, to, laneX, railY);
    var kind = FLOW_EDGE_KINDS.indexOf(edge.kind) >= 0 ? edge.kind : 'parent';
    outEdges.push({
      id: String(edge.id || (edge.from + '>' + edge.to)),
      kind: kind,
      label: edge.label || '',
      d: geometry.d,
      mx: flowRound(geometry.mx),
      my: flowRound(geometry.my),
      from: String(edge.from),
      to: String(edge.to),
      fromCol: from.col,
      toCol: to.col,
      fromPhase: from.node.phase,
      toPhase: to.node.phase,
      fromTitle: from.node.title,
      toTitle: to.node.title
    });
  }

  var lastColumn = columns[columns.length - 1];
  var maxRight = Math.max(FLOW_PAD + FLOW_NODE_W, lastColumn ? lastColumn.x + nodeW : FLOW_NODE_W);
  for (var r = 0; r < outNodes.length; r += 1) {
    if (outNodes[r].x + outNodes[r].w > maxRight) maxRight = outNodes[r].x + outNodes[r].w;
  }
  var contentW = flowSnap(maxRight + FLOW_PAD);
  var contentH = flowSnap(Math.max(
    maxBottom + FLOW_PAD,
    railUsed ? railY + FLOW_PAD : 0,
    FLOW_PAD * 2 + FLOW_HEADER_H + nodeH,
    180
  ));

  return {
    nodes: outNodes,
    edges: outEdges,
    columns: columns,
    order: order,
    bounds: { minX: 0, minY: 0, width: contentW, height: contentH },
    nodeW: nodeW,
    nodeH: nodeH,
    gapX: gapX,
    gapY: gapY,
    railY: railY,
    hiddenNodes: globalHidden + columnHidden,
    hiddenColumns: columnHidden,
    globalHidden: globalHidden,
    key: flowSignature(source, edges) + '@' + nodeW + '@' + (dense ? 'dense' : 'normal') + '@' + String(maxPerColumn || 'all')
  };
}

/* Stacked layout for narrow panes. The five type groups keep the same
   Goal -> Intent -> Fact -> Finding -> Asset order, but become full-width
   sections with one or two readable cards per row. It returns the same shape
   as flowLayout where it matters (order, hidden counts, a signature key) so
   selection, the phase filter and the inspector stay identical in both modes. */
function flowStackLayout(allNodes, allEdges, width, options) {
  var source = (allNodes || []).filter(Boolean);
  var edges = allEdges || [];
  var opts = options || {};
  var maxPerSection = opts.maxPerSection === 0 ? 0 : (opts.maxPerSection || FLOW_COL_MAX);
  var paneWidth = Math.max(280, Number(width) || 420);

  var globalHidden = 0;
  var nodes = source.slice();
  if (nodes.length > FLOW_MAX_NODES) {
    nodes = nodes.sort(flowNewestFirst).slice(0, FLOW_MAX_NODES);
    globalHidden = source.length - nodes.length;
  }

  var byType = { goal: [], intent: [], fact: [], finding: [], asset: [] };
  var totalsByType = { goal: 0, intent: 0, fact: 0, finding: 0, asset: 0 };
  for (var i = 0; i < nodes.length; i += 1) {
    var node = nodes[i];
    var type = FLOW_NODE_TYPES.indexOf(node.type) >= 0 ? node.type : 'fact';
    byType[type].push(node);
    totalsByType[type] += 1;
  }
  FLOW_NODE_TYPES.forEach(function (item) {
    byType[item].sort(flowCompareNodes);
  });

  var usable = Math.max(240, paneWidth - FLOW_STACK_PAD * 2);
  var columns = Math.max(1, Math.min(FLOW_STACK_MAX_COLS, Math.floor((usable + FLOW_STACK_GAP) / (FLOW_STACK_CARD_MIN + FLOW_STACK_GAP))));
  var cardW = Math.floor((usable - (columns - 1) * FLOW_STACK_GAP) / columns);
  var hiddenPerSection = 0;
  var sections = [];
  var order = [];
  var visibleById = {};
  var visibleNodesById = {};
  var sectionHiddenTotal = 0;

  FLOW_NODE_TYPES.forEach(function (item) {
    var bucket = byType[item];
    var total = totalsByType[item];
    var hidden = 0;
    var visible = bucket;
    if (maxPerSection && bucket.length > maxPerSection) {
      hidden = bucket.length - maxPerSection;
      visible = bucket.slice(bucket.length - maxPerSection);
      sectionHiddenTotal += hidden;
    }
    var phaseCount = {};
    var phase = '';
    var phaseBest = 0;
    for (var p = 0; p < visible.length; p += 1) {
      var key = String(visible[p].phase || '');
      if (!key) continue;
      phaseCount[key] = (phaseCount[key] || 0) + 1;
      if (phaseCount[key] > phaseBest) {
        phaseBest = phaseCount[key];
        phase = key;
      }
    }
    var rendered = visible.map(function (entry, index) {
      visibleById[entry.id] = item;
      visibleNodesById[entry.id] = entry;
      order.push(entry.id);
      return {
        node: entry,
        type: item,
        index: index,
        x: 0,
        y: 0,
        w: cardW,
        h: FLOW_NODE_H,
        col: FLOW_NODE_TYPES.indexOf(item),
        phase: entry.phase || '',
        tint: flowPhaseTint(entry.phase)
      };
    });
    sections.push({
      type: item,
      label: flowTypeLabel(opts.lang || 'en', item),
      columns: columns,
      cardW: cardW,
      count: rendered.length,
      total: total,
      hidden: hidden,
      nodes: rendered,
      phase: phase,
      phaseCount: phaseBest,
      tint: flowPhaseTint(phase)
    });
  });

  var outEdges = [];
  var linksById = {};
  for (var e = 0; e < edges.length && outEdges.length < FLOW_MAX_EDGES; e += 1) {
    var edge = edges[e];
    if (!edge) continue;
    var fromType = visibleById[edge.from];
    var toType = visibleById[edge.to];
    if (!fromType || !toType || edge.from === edge.to) continue;
    var kind = FLOW_EDGE_KINDS.indexOf(edge.kind) >= 0 ? edge.kind : 'parent';
    outEdges.push({
      id: String(edge.id || (edge.from + '>' + edge.to)),
      kind: kind,
      label: edge.label || '',
      from: String(edge.from),
      to: String(edge.to),
      fromType: fromType,
      toType: toType,
      fromTitle: String((visibleNodesById[edge.from] && visibleNodesById[edge.from].title) || ''),
      toTitle: String((visibleNodesById[edge.to] && visibleNodesById[edge.to].title) || '')
    });
    if (!linksById[edge.from]) linksById[edge.from] = { in: 0, out: 0 };
    if (!linksById[edge.to]) linksById[edge.to] = { in: 0, out: 0 };
    linksById[edge.from].out += 1;
    linksById[edge.to].in += 1;
  }

  var hiddenNodes = globalHidden + sectionHiddenTotal;
  return {
    nodes: sections.reduce(function (list, section) { return list.concat(section.nodes); }, []),
    sections: sections,
    order: order,
    edges: outEdges,
    linksById: linksById,
    columns: columns,
    cardW: cardW,
    nodeW: cardW,
    nodeH: FLOW_NODE_H,
    gapX: FLOW_STACK_GAP,
    gapY: FLOW_STACK_GAP,
    hiddenNodes: hiddenNodes,
    hiddenColumns: sectionHiddenTotal,
    globalHidden: globalHidden,
    bounds: { minX: 0, minY: 0, width: Math.round(paneWidth), height: 720 },
    key: flowSignature(source, edges) + '@stack@' + String(cardW) + '@' + String(columns) + '@' + String(maxPerSection || 'all')
  };
}


function flowViewAt(size, bounds, k, anchor) {
  var width = Math.max(1, size && size.w || 0);
  var height = Math.max(1, size && size.h || 0);
  var boxW = Math.max(120, bounds ? bounds.width : 120);
  var boxH = Math.max(120, bounds ? bounds.height : 120);
  var minX = bounds ? bounds.minX : 0;
  var minY = bounds ? bounds.minY : 0;
  var x = (width - boxW * k) / 2 - minX * k;
  /* 'start' keeps the first columns fully inside the viewport instead of
     centring a graph that is wider than the pane and cutting both edges. */
  var y = (height - boxH * k) / 2 - minY * k;
  if (anchor === 'start') {
    x = FLOW_START_PAD - minX * k;
    y = FLOW_START_PAD - minY * k;
  }
  return {
    k: k,
    x: x,
    y: y
  };
}

/* Natural scale at which the whole graph would fit the pane. */
function flowNaturalScale(size, bounds) {
  var width = Math.max(1, size && size.w || 0);
  var height = Math.max(1, size && size.h || 0);
  var boxW = Math.max(120, bounds ? bounds.width : 120);
  var boxH = Math.max(120, bounds ? bounds.height : 120);
  return Math.min((width - 24) / boxW, (height - 24) / boxH, 1.25);
}

/* A five-column DAG in a narrow sidebar shrinks past readability at a pure fit.
   Fit may go down to the absolute floor so the whole graph is visible; the
   default camera keeps a readable scale and starts at the first column. */
function flowFitView(size, bounds, minScale, anchor) {
  var scale = flowNaturalScale(size, bounds);
  scale = flowClamp(scale, minScale || FLOW_MIN_K, FLOW_MAX_K);
  return flowViewAt(size, bounds, scale, anchor);
}

/* Default view: the natural fit when it is readable, otherwise the 0.7 reading
   view anchored to the start so Goal/Intent/Fact cards are never half-cut.
   Narrow panes (<= 420px) scale the reading view down just enough that the
   first two columns stay fully inside the pane; Fit still reaches every column. */
function flowTwoColumnScale(size) {
  var width = Math.max(1, size && size.w || 0);
  var firstTwoRight = FLOW_PAD + FLOW_NODE_W + FLOW_GAP_X + FLOW_NODE_W;
  var usable = width - FLOW_START_PAD - FLOW_NARROW_GUTTER;
  var scale = usable > 0 ? usable / firstTwoRight : FLOW_NARROW_MIN_K;
  return flowClamp(scale, FLOW_NARROW_MIN_K, FLOW_READABLE_K);
}

function flowDefaultView(size, bounds) {
  var natural = flowNaturalScale(size, bounds);
  if (natural >= FLOW_DEFAULT_K) return flowViewAt(size, bounds, FLOW_DEFAULT_K);
  if (natural >= FLOW_READABLE_K) return flowViewAt(size, bounds, natural);
  var width = Math.max(1, size && size.w || 0);
  if (width <= FLOW_NARROW_MAX_W) {
    return flowViewAt(size, bounds, flowTwoColumnScale(size), 'start');
  }
  return flowViewAt(size, bounds, FLOW_READABLE_K, 'start');
}

/* ------------------------------------------------------------------ styles */

var FLOW_CSS = [
  '.rt-flow-root{position:relative;display:flex;flex-direction:column;width:100%;height:100%;min-height:320px;min-width:0;box-sizing:border-box;overflow:hidden;color:var(--dsw-alias-label-primary,currentColor);font:inherit;font-size:12px;background:transparent}',
  '.rt-flow-toolbar{display:flex;align-items:center;gap:6px;flex-wrap:wrap;padding:6px 10px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.22));min-width:0}',
  '.rt-flow-title{display:flex;align-items:baseline;gap:7px;margin-right:auto;min-width:0;font-weight:600;font-size:12.5px;letter-spacing:.01em}',
  '.rt-flow-count{font-weight:500;font-size:11px;color:var(--dsw-alias-label-secondary,currentColor);font-variant-numeric:tabular-nums;white-space:nowrap}',
  '.rt-flow-controls{display:flex;align-items:center;gap:4px;flex-wrap:wrap}',
  '.rt-flow-btn{appearance:none;-webkit-appearance:none;border:1px solid var(--dsw-alias-border-l2,rgba(127,127,127,.3));background:var(--dsw-alias-button-tool-bar-fill,rgba(127,127,127,.08));color:inherit;border-radius:7px;height:26px;min-width:26px;padding:0 8px;font:inherit;font-size:11.5px;line-height:1;display:inline-flex;align-items:center;justify-content:center;gap:5px;cursor:pointer;transition:background .14s ease,border-color .14s ease}',
  '.rt-flow-btn:hover:not(:disabled){background:var(--dsw-alias-interactive-bg-hover,rgba(127,127,127,.16));border-color:var(--dsw-alias-border-l3,rgba(127,127,127,.4))}',
  '.rt-flow-btn:active:not(:disabled){background:var(--dsw-alias-interactive-bg-active,rgba(127,127,127,.24))}',
  '.rt-flow-btn:disabled{opacity:.4;cursor:default}',
  '.rt-flow-btn:focus-visible{outline:2px solid var(--dsw-alias-label-primary-bluish,var(--dsw-alias-brand-primary,#4f8cff));outline-offset:2px}',
  '.rt-flow-zoom{min-width:44px;text-align:center;font-size:11px;font-variant-numeric:tabular-nums;color:var(--dsw-alias-label-secondary,currentColor)}',
  '.rt-flow-filter-chip{display:inline-flex;align-items:center;gap:4px;max-width:190px;padding:2px 8px;border-radius:999px;border:1px solid var(--dsw-alias-state-warn-primary,rgba(224,160,48,.55));background:var(--dsw-alias-state-warn-tertiary,rgba(224,160,48,.14));color:var(--dsw-alias-label-primary,currentColor);font-size:10.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
  '.rt-flow-stage{position:relative;display:flex;flex-direction:column;flex:1 1 auto;min-height:220px;overflow:hidden;contain:layout paint;background-color:color-mix(in srgb,var(--dsw-alias-label-primary,#111) 4%,var(--dsw-alias-bg-layer-2,#fff));background-image:radial-gradient(120% 90% at 18% 0%,color-mix(in srgb,var(--rt-accent,#3b82f6) 6%,transparent),transparent 62%)}',
  '.rt-flow-svg{display:block;flex:1 1 auto;min-height:0;width:100%;height:100%;touch-action:none;cursor:grab;user-select:none;-webkit-user-select:none}',
  '.rt-flow-svg text{font-family:inherit}',
  '.rt-flow-svg.rt-flow-panning{cursor:grabbing}',
  '.rt-flow-colchips{position:absolute;top:8px;left:8px;right:8px;z-index:4;display:flex;flex-wrap:wrap;gap:4px;pointer-events:none}',
  '.rt-flow-colchip{display:inline-flex;align-items:center;gap:5px;max-width:180px;padding:2px 8px;border-radius:999px;border:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.28));background:color-mix(in srgb,var(--dsw-alias-bg-layer-1,#16181d) 84%,transparent);color:var(--dsw-alias-label-secondary,currentColor);font-size:10.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;box-shadow:0 2px 8px rgba(0,0,0,.14)}',
  '.rt-flow-colchip b{font-weight:650;color:var(--dsw-alias-label-primary,currentColor);font-variant-numeric:tabular-nums}',
  '.rt-flow-node{cursor:pointer;outline:none;filter:drop-shadow(0 1.5px 2.5px rgba(0,0,0,.16));transition:opacity .14s ease}',
  '.rt-flow-node .rt-flow-focus-ring{opacity:0;transition:opacity .14s ease}',
  '.rt-flow-node:focus-visible .rt-flow-focus-ring{opacity:1}',
  '.rt-flow-node:hover .rt-flow-node-bg{stroke-width:1.4;fill:var(--dsw-alias-card-fill-hover,var(--dsw-alias-bg-layer-2,rgba(127,127,127,.16)))}',
  '.rt-flow-node:focus-visible .rt-flow-node-bg{stroke-width:1.4;stroke:var(--dsw-alias-label-primary-bluish,var(--dsw-alias-brand-primary,#4f8cff))}',
  '.rt-flow-node.rt-flow-node-linked .rt-flow-node-bg{stroke:var(--rt-accent,var(--dsw-alias-state-business-primary,#3b82f6));stroke-width:1.5}',
  '@supports not selector(:focus-visible){.rt-flow-node:focus .rt-flow-focus-ring{opacity:1}}',
  '.rt-flow-node-bg,.rt-flow-focus-ring{transition:stroke .14s ease,fill .14s ease,opacity .14s ease}',
  '.rt-flow-selected-ring{opacity:.9}',
  '.rt-flow-edge{transition:opacity .14s ease}',
  '.rt-flow-edge-label{transition:opacity .14s ease}',
  '.rt-flow-edge-hit{stroke:transparent;stroke-width:16;fill:none;pointer-events:stroke}',
  '.rt-flow-empty{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:8px;padding:24px;text-align:center}',
  '.rt-flow-empty-title{font-size:13px;font-weight:600}',
  '.rt-flow-empty-hint{margin:0;max-width:380px;font-size:11.5px;line-height:1.5;color:var(--dsw-alias-label-secondary,currentColor)}',
  '.rt-flow-empty-types{display:flex;flex-wrap:wrap;justify-content:center;gap:6px;margin-top:4px}',
  '.rt-flow-empty-type{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:999px;border:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.24));font-size:10.5px;color:var(--dsw-alias-label-secondary,currentColor)}',
  '.rt-flow-stack{position:relative;flex:1 1 auto;min-height:0;overflow:auto;display:flex;flex-direction:column;gap:8px;padding:10px;scroll-padding-top:8px}',
  '.rt-flow-section{flex:0 0 auto;border:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.24));border-radius:11px;background:color-mix(in srgb,var(--dsw-alias-card-fill,rgba(127,127,127,.06)) 78%,transparent);min-width:0;overflow:hidden}',
  '.rt-flow-section-head{display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0;padding:7px 9px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.2));background:color-mix(in srgb,var(--rt-section-color,var(--rt-accent)) 7%,var(--dsw-alias-bg-layer-1,rgba(127,127,127,.08)))}',
  '.rt-flow-section-title{font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--dsw-alias-label-primary,currentColor);white-space:nowrap}',
  '.rt-flow-section-count{font-size:10.5px;font-variant-numeric:tabular-nums;color:var(--dsw-alias-label-secondary,currentColor);white-space:nowrap}',
  '.rt-flow-section-links{display:flex;align-items:center;gap:4px;flex-wrap:wrap;margin-left:auto;min-width:0}',
  '.rt-flow-section-link{display:inline-flex;align-items:center;gap:3px;max-width:100%;padding:1px 6px;border-radius:999px;border:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.26));color:var(--dsw-alias-label-secondary,currentColor);font-size:10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
  '.rt-flow-section-grid{display:grid;grid-template-columns:repeat(var(--rt-section-cols,1),minmax(0,1fr));gap:8px;padding:8px;align-items:start}',
  '.rt-flow-section-empty{margin:0;padding:9px 10px;font-size:11px;color:var(--dsw-alias-label-tertiary,currentColor)}',
  '.rt-flow-card{position:relative;display:flex;flex-direction:column;gap:6px;min-width:0;text-align:left;font:inherit;font-size:12px;color:inherit;background:var(--dsw-alias-card-fill,var(--dsw-alias-bg-layer-1,rgba(127,127,127,.08)));border:1px solid var(--dsw-alias-border-l2,rgba(127,127,127,.32));border-left:3px solid var(--rt-card-color,var(--rt-accent));border-radius:10px;padding:9px 10px 8px;cursor:pointer;transition:border-color .14s ease,background .14s ease,box-shadow .14s ease,opacity .14s ease}',
  '.rt-flow-card:hover{border-color:var(--dsw-alias-border-l3,rgba(127,127,127,.5));background:var(--dsw-alias-card-fill-hover,var(--dsw-alias-bg-layer-2,rgba(127,127,127,.14)))}',
  '.rt-flow-card:focus-visible{outline:2px solid var(--rt-accent);outline-offset:2px}',
  '.rt-flow-card-selected{border-color:var(--rt-accent);box-shadow:inset 0 0 0 1px color-mix(in srgb,var(--rt-accent) 55%,transparent),0 6px 16px rgba(0,0,0,.18)}',
  '.rt-flow-card-linked{border-color:color-mix(in srgb,var(--rt-accent) 55%,var(--dsw-alias-border-l2,rgba(127,127,127,.32)))}',
  '.rt-flow-card-head{display:flex;align-items:center;gap:6px;min-width:0}',
  '.rt-flow-card-type{font-size:9.5px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--rt-card-color,var(--rt-accent));white-space:nowrap}',
  '.rt-flow-card-status{display:inline-flex;align-items:center;gap:4px;margin-left:auto;min-width:0;font-size:10px;color:var(--dsw-alias-label-secondary,currentColor);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
  '.rt-flow-card-title{font-size:12.5px;font-weight:600;line-height:1.35;overflow-wrap:anywhere;word-break:break-word;min-width:0}',
  '.rt-flow-card-meta{display:flex;align-items:center;gap:4px;flex-wrap:wrap;min-width:0}',
  '.rt-flow-card-chip{display:inline-flex;align-items:center;max-width:100%;padding:1px 6px;border-radius:999px;border:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.25));background:var(--dsw-alias-bg-layer-1,rgba(127,127,127,.08));color:var(--dsw-alias-label-secondary,currentColor);font-size:10px;overflow-wrap:anywhere;word-break:break-word}',
  '.rt-flow-card-sev{color:var(--dsw-alias-label-primary,currentColor);font-weight:600}',
  '.rt-flow-card-asset{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;max-width:100%;overflow-wrap:anywhere}',
  '.rt-flow-card-foot{display:flex;align-items:center;justify-content:space-between;gap:6px;min-width:0;font-size:10px;color:var(--dsw-alias-label-tertiary,currentColor)}',
  '.rt-flow-card-links{white-space:nowrap;font-variant-numeric:tabular-nums}',
  '.rt-flow-card-time{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
  '.rt-flow-dot{display:inline-block;width:7px;height:7px;border-radius:50%;flex:0 0 auto}',
  '.rt-flow-legend{position:absolute;left:10px;bottom:10px;z-index:3;max-width:246px;padding:7px 9px 8px;border-radius:9px;border:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.26));background:var(--dsw-alias-bg-layer-1,rgba(127,127,127,.10));box-shadow:0 6px 18px rgba(0,0,0,.16);backdrop-filter:blur(7px)}',
  '.rt-flow-legend-title{font-size:10.5px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--dsw-alias-label-tertiary,currentColor);margin-bottom:5px}',
  '.rt-flow-legend-grid{display:grid;grid-template-columns:1fr 1fr;gap:3px 10px;align-items:center}',
  '.rt-flow-legend-item{display:inline-flex;align-items:center;gap:5px;font-size:10.5px;color:var(--dsw-alias-label-secondary,currentColor);min-width:0;white-space:nowrap}',
  '.rt-flow-legend-sep{grid-column:1/-1;height:1px;margin:3px 0;background:var(--dsw-alias-border-l1,rgba(127,127,127,.24))}',
  '.rt-flow-swatch{display:inline-block;width:8px;height:8px;border-radius:2px;flex:0 0 auto}',
  '.rt-flow-more{position:absolute;right:10px;bottom:10px;z-index:3;display:flex;flex-direction:column;align-items:flex-end;gap:4px;pointer-events:none}',
  '.rt-flow-more span{padding:2px 8px;border-radius:999px;border:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.26));background:var(--dsw-alias-bg-layer-1,rgba(127,127,127,.10));color:var(--dsw-alias-label-secondary,currentColor);font-size:10.5px;white-space:nowrap}',
  '.rt-flow-offscreen{position:absolute;left:50%;bottom:34px;transform:translateX(-50%);z-index:3;height:28px;padding:0 10px;font-size:11px;background:var(--dsw-alias-bg-layer-2,rgba(127,127,127,.18));border-color:var(--dsw-alias-border-l3,rgba(127,127,127,.5));box-shadow:0 6px 18px rgba(0,0,0,.18)}',
  '.rt-flow-hint{position:absolute;left:50%;bottom:10px;transform:translateX(-50%);z-index:2;padding:2px 9px;border-radius:999px;border:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.22));background:color-mix(in srgb,var(--dsw-alias-bg-layer-1,#16181d) 82%,transparent);color:var(--dsw-alias-label-tertiary,currentColor);font-size:10px;white-space:nowrap;pointer-events:none}',
  '.rt-inspector{position:absolute;top:0;right:0;bottom:0;width:344px;max-width:calc(100% - 12px);display:flex;flex-direction:column;z-index:8;overflow:hidden;background:var(--dsw-alias-bg-layer-1,var(--dsw-alias-bg-base,#16181d));border-left:1px solid var(--dsw-alias-border-l2,rgba(127,127,127,.3));box-shadow:-14px 0 32px rgba(0,0,0,.22);color:var(--dsw-alias-label-primary,currentColor);font:inherit;font-size:12px}',
  '.rt-inspector-head{display:flex;align-items:center;gap:8px;padding:9px 10px 9px 12px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.22))}',
  '.rt-inspector-type{display:inline-flex;align-items:center;gap:5px;padding:2px 8px 2px 6px;border-radius:999px;border:1px solid var(--dsw-alias-border-l2,rgba(127,127,127,.3));font-size:10.5px;font-weight:600;letter-spacing:.03em;text-transform:uppercase}',
  '.rt-inspector-close{margin-left:auto;width:28px;height:28px;border-radius:7px;border:1px solid transparent;background:transparent;color:inherit;font:inherit;font-size:16px;line-height:1;display:inline-flex;align-items:center;justify-content:center;cursor:pointer}',
  '.rt-inspector-close:hover{background:var(--dsw-alias-interactive-bg-hover,rgba(127,127,127,.16))}',
  '.rt-inspector-close:focus-visible,.rt-inspector summary:focus-visible{outline:2px solid var(--dsw-alias-label-primary-bluish,var(--dsw-alias-brand-primary,#4f8cff));outline-offset:1px}',
  '.rt-inspector-body{flex:1 1 auto;min-height:0;overflow:auto;padding:10px 12px 20px;display:flex;flex-direction:column;gap:10px}',
  '.rt-inspector-title{margin:0;font-size:13.5px;line-height:1.4;font-weight:600;word-break:break-word}',
  '.rt-inspector-sub{font-size:11px;color:var(--dsw-alias-label-secondary,currentColor)}',
  '.rt-inspector-rows{display:flex;flex-direction:column;gap:4px}',
  '.rt-inspector-row{display:grid;grid-template-columns:92px 1fr;gap:8px;align-items:baseline}',
  '.rt-inspector-label{font-size:10.5px;letter-spacing:.03em;text-transform:uppercase;color:var(--dsw-alias-label-secondary,currentColor);white-space:nowrap}',
  '.rt-inspector-value{font-size:11.5px;color:var(--dsw-alias-label-primary,currentColor);word-break:break-word}',
  '.rt-inspector-chips{display:flex;flex-wrap:wrap;gap:5px}',
  '.rt-inspector-connections{display:flex;flex-direction:column;gap:3px;min-width:0}',
  '.rt-inspector-connection{display:flex;align-items:center;gap:5px;min-width:0;width:100%;padding:4px 6px;border-radius:6px;border:1px solid transparent;background:transparent;color:inherit;font:inherit;font-size:11px;text-align:left;text-decoration:none;overflow-wrap:anywhere}',
  'button.rt-inspector-connection{cursor:pointer;transition:background .14s ease,border-color .14s ease}',
  'button.rt-inspector-connection:hover{background:var(--dsw-alias-interactive-bg-hover,rgba(127,127,127,.12));border-color:var(--dsw-alias-border-l1,rgba(127,127,127,.22))}',
  'button.rt-inspector-connection:focus-visible{outline:2px solid var(--rt-accent);outline-offset:1px}',
  '.rt-inspector-connection-dir{color:var(--dsw-alias-label-secondary,currentColor);white-space:nowrap;flex:0 0 auto}',
  '.rt-inspector-connection-type{color:var(--dsw-alias-label-tertiary,currentColor);white-space:nowrap;flex:0 0 auto}',
  '.rt-inspector-connection-title{min-width:0;overflow-wrap:anywhere;color:var(--dsw-alias-label-primary,currentColor)}',
  '.rt-inspector-chip{display:inline-flex;align-items:center;gap:4px;padding:2px 7px;border-radius:999px;border:1px solid var(--dsw-alias-border-l2,rgba(127,127,127,.3));font-size:10.5px;background:var(--dsw-alias-bg-layer-2,rgba(127,127,127,.08));color:var(--dsw-alias-label-primary,currentColor);white-space:nowrap}',
  '.rt-inspector-section{display:flex;flex-direction:column;gap:5px;border-top:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.18));padding-top:9px}',
  '.rt-inspector-field{display:flex;flex-direction:column;gap:4px}',
  '.rt-inspector-section-title{font-size:10.5px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--dsw-alias-label-tertiary,currentColor)}',
  '.rt-inspector-pre{margin:0;padding:7px 9px;border-radius:7px;border:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.22));background:var(--dsw-alias-markdown-code-block,rgba(127,127,127,.08));color:var(--dsw-alias-label-primary,currentColor);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:10.5px;line-height:1.5;white-space:pre-wrap;word-break:break-word;max-height:220px;overflow:auto}',
  '.rt-inspector-code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:10.5px;word-break:break-all}',
  '.rt-inspector-empty{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;flex:1 1 auto;padding:26px 18px;text-align:center;color:var(--dsw-alias-label-secondary,currentColor);font-size:11.5px}',
  '.rt-inspector-details{border-top:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.18));padding-top:8px}',
  '.rt-inspector-details summary{cursor:pointer;font-size:10.5px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--dsw-alias-label-tertiary,currentColor)}',
  '.rt-inspector-details summary:hover{color:var(--dsw-alias-label-primary,currentColor)}',
  '@container rt-root (max-width: 520px){.rt-inspector{width:100%;max-width:100%;border-left:0}.rt-inspector-row{grid-template-columns:minmax(76px,88px) minmax(0,1fr)}.rt-flow-stack{padding:8px;gap:7px}.rt-flow-section-grid{padding:7px;gap:7px}.rt-flow-toolbar{padding:6px 8px}}',
  '@media (prefers-reduced-motion:reduce){.rt-flow-root *,.rt-inspector *{animation:none!important;transition:none!important}}'
].join('\n');

function FlowStyles() {
  return FlowH('style', null, FLOW_CSS);
}

/* ------------------------------------------------------------------ legend */

function FlowLegend(props) {
  var lang = props && props.lang || 'en';
  var items = [];
  FLOW_NODE_TYPES.forEach(function (type) {
    items.push(FlowH('span', { key: 'n-' + type, className: 'rt-flow-legend-item' },
      FlowH('i', { className: 'rt-flow-swatch', style: { background: flowTypeColor(type) }, 'aria-hidden': 'true' }),
      flowTypeLabel(lang, type)
    ));
  });
  items.push(FlowH('div', { key: 'sep', className: 'rt-flow-legend-sep', 'aria-hidden': 'true' }));
  FLOW_EDGE_KINDS.forEach(function (kind) {
    var style = FLOW_EDGE_STYLES[kind];
    items.push(FlowH('span', { key: 'e-' + kind, className: 'rt-flow-legend-item' },
      FlowH('svg', { width: 24, height: 10, viewBox: '0 0 24 10', 'aria-hidden': 'true' },
        FlowH('path', {
          d: 'M1 5 H23',
          fill: 'none',
          stroke: style.color,
          strokeWidth: Math.min(style.sw, 2.4),
          strokeDasharray: style.dash || undefined,
          strokeLinecap: 'round'
        })
      ),
      flowEdgeLabel(lang, kind)
    ));
  });
  return FlowH('div', {
    id: props && props.id,
    className: 'rt-flow-legend',
    role: 'group',
    'aria-label': flowT(lang, 'flow.legend', 'Legend')
  },
    FlowH('div', { className: 'rt-flow-legend-title' }, flowT(lang, 'flow.legend', 'Legend')),
    FlowH('div', { className: 'rt-flow-legend-grid' }, items)
  );
}

/* ------------------------------------------------------------------ node + edge drawing */

function flowNodeAriaLabel(lang, item, severity, phaseName) {
  var node = item.node || {};
  var parts = [flowTypeLabel(lang, item.type)];
  var title = String(node.title || '').trim();
  if (title) parts.push(title);
  if (node.status) parts.push(flowHumanize(node.status));
  if (phaseName) parts.push(phaseName);
  if (severity) {
    parts.push(severity.cvss !== null ? 'CVSS ' + flowNumText(severity.cvss) + ' ' + severity.id : severity.id);
  }
  return parts.join(', ');
}

function flowNodeElement(item, ctx) {
  var node = item.node || {};
  var type = item.type;
  var color = flowTypeColor(type);
  var selected = ctx.selectedId === node.id;
  var phaseDim = ctx.phaseFilter && node.phase !== ctx.phaseFilter;
  var linked = Boolean(ctx.endpointIds && ctx.endpointIds[node.id]);
  var edgeDim = Boolean(ctx.hoveredEdgeId) && !linked && !selected;
  var dim = phaseDim && !selected;
  var severity = (type === 'finding' || node.cvss !== null && node.cvss !== undefined && node.cvss !== '') ? flowSeverity(node) : null;
  var phaseName = flowPhaseName(ctx.snapshot, node, ctx.lang);
  var phaseText = phaseName || flowHumanize(node.phase);
  var statusKey = 'nodeStatus.' + String(node.status || '').toLowerCase();
  var statusText = flowT(ctx.lang, statusKey, '') || flowHumanize(node.status);
  var titleChars = Math.max(14, Math.floor((item.w - 28) / 6.1));
  var titleLines = flowWrapText(node.title || '', titleChars, 2);
  var confidenceText = flowConfidenceText(node);
  var statusChars = Math.max(6, Math.floor((item.w - 108) / 5.2));
  var statusSafe = flowTruncateText(statusText, statusChars);
  var statusW = statusSafe.length * 5.2;
  var phaseChars = Math.max(6, Math.floor((item.w - 42 - statusW) / 5.2));
  var badges = [];
  var opacity = 1;
  if (dim) opacity = 0.26;
  else if (edgeDim) opacity = 0.58;

  if (severity) {
    var sevText = flowT(ctx.lang, 'severity.' + (severity.id === 'none' ? 'info' : severity.id), severity.text);
    var sevWidth = Math.min(item.w - 26, Math.max(34, 16 + sevText.length * 5.4));
    badges.push(FlowH('g', { key: 'sev' },
      FlowH('rect', {
        x: 13,
        y: 54,
        width: sevWidth,
        height: 18,
        rx: 9,
        fill: severity.fill,
        stroke: severity.color,
        strokeWidth: 1
      }),
      FlowH('text', { x: 13 + 7, y: 66.5, fill: FLOW_TEXT, fontSize: 9.5, fontWeight: 600 }, sevText)
    ));
  } else if (confidenceText) {
    var confWidth = Math.min(84, Math.max(34, 16 + confidenceText.length * 5.2));
    badges.push(FlowH('g', { key: 'conf' },
      FlowH('rect', {
        x: 13,
        y: 54,
        width: confWidth,
        height: 18,
        rx: 9,
        fill: 'var(--dsw-alias-bg-layer-2, rgba(127,127,127,.08))',
        stroke: FLOW_NODE_BORDER,
        strokeWidth: 1
      }),
      FlowH('text', { x: 13 + 7, y: 66.5, fill: FLOW_MUTED, fontSize: 9.5, fontWeight: 600 }, confidenceText)
    ));
  }

  return FlowH('g', {
    key: 'node-' + node.id,
    className: 'rt-flow-node' + (linked ? ' rt-flow-node-linked' : ''),
    'data-flow-node': node.id,
    'data-flow-type': type,
    'data-flow-status': String(node.status || ''),
    transform: 'translate(' + flowRound(item.x) + ' ' + flowRound(item.y) + ')',
    role: 'button',
    tabIndex: 0,
    'aria-pressed': selected ? 'true' : 'false',
    'aria-label': flowNodeAriaLabel(ctx.lang, item, severity, phaseName),
    style: { opacity: opacity, transition: 'opacity .14s ease' },
    ref: function (element) {
      if (element) ctx.refs.current[node.id] = element;
      else delete ctx.refs.current[node.id];
    },
    onClick: function (event) {
      if (event && event.stopPropagation) event.stopPropagation();
      if (event && event.currentTarget && typeof event.currentTarget.focus === 'function') {
        try { event.currentTarget.focus(); } catch (error) { /* focus is best effort */ }
      }
      ctx.onSelect(node.id);
    },
    onKeyDown: function (event) {
      ctx.onNodeKeyDown(event, node.id);
    }
  },
    FlowH('rect', {
      className: 'rt-flow-node-bg',
      x: 0,
      y: 0,
      width: item.w,
      height: item.h,
      rx: 10,
      ry: 10,
      fill: FLOW_NODE_BG,
      stroke: FLOW_NODE_BORDER,
      strokeWidth: 1
    }),
    FlowH('rect', { x: 1.5, y: 10, width: 3, height: item.h - 20, rx: 1.5, fill: color, 'aria-hidden': 'true' }),
    FlowH('text', {
      x: 14,
      y: 15,
      fill: color,
      fontSize: 8.5,
      fontWeight: 700,
      letterSpacing: '.08em'
    }, flowTypeLabel(ctx.lang, type).toUpperCase()),
    FlowH('text', {
      x: 14,
      y: 34,
      fill: FLOW_TEXT,
      fontSize: 12.5,
      fontWeight: 600
    }, titleLines[0] || ''),
    titleLines[1] ? FlowH('text', {
      x: 14,
      y: 49,
      fill: FLOW_TEXT,
      fontSize: 12.5,
      fontWeight: 600
    }, titleLines[1]) : null,
    badges,
    FlowH('text', {
      x: 14,
      y: item.h - 9,
      fill: FLOW_MUTED,
      fontSize: 9.5
    }, flowTruncateText(phaseText, phaseChars)),
    FlowH('circle', {
      cx: item.w - 16 - statusW,
      cy: item.h - 13,
      r: 3,
      fill: flowStatusColor(node.status),
      'aria-hidden': 'true'
    }),
    FlowH('text', {
      x: item.w - 12,
      y: item.h - 9,
      fill: FLOW_MUTED,
      fontSize: 9.5,
      fontWeight: 600,
      textAnchor: 'end'
    }, statusSafe),
    FlowH('rect', {
      className: 'rt-flow-focus-ring',
      x: -3.5,
      y: -3.5,
      width: item.w + 7,
      height: item.h + 7,
      rx: 13,
      fill: 'none',
      stroke: FLOW_ACCENT,
      strokeWidth: 2
    }),
    selected ? FlowH('rect', {
      className: 'rt-flow-selected-ring',
      x: -2.5,
      y: -2.5,
      width: item.w + 5,
      height: item.h + 5,
      rx: 12,
      fill: 'none',
      stroke: FLOW_ACCENT,
      strokeWidth: 2,
      strokeDasharray: '5 4'
    }) : null
  );
}

/* Stacked-layout card: a real button, so keyboard selection, focus rings and
   the native accessible name work without an SVG role shim. */
function flowStackCard(item, ctx) {
  var node = item.node || {};
  var type = item.type;
  var color = flowTypeColor(type);
  var selected = ctx.selectedId === node.id;
  var neighbor = Boolean(ctx.neighborIds && ctx.neighborIds[node.id]);
  var dim = ctx.phaseFilter && node.phase !== ctx.phaseFilter && !selected;
  var severity = (type === 'finding' || node.cvss !== null && node.cvss !== undefined && node.cvss !== '') ? flowSeverity(node) : null;
  var phaseName = flowPhaseName(ctx.snapshot, node, ctx.lang);
  var phaseText = phaseName || flowHumanize(node.phase);
  var statusText = flowT(ctx.lang, 'nodeStatus.' + String(node.status || '').toLowerCase(), '') || flowHumanize(node.status);
  var confidence = flowConfidenceText(node);
  var links = (ctx.linksById && ctx.linksById[node.id]) || { in: 0, out: 0 };
  var linkCount = links.in + links.out;
  var title = String(node.title || '');
  var meta = [];
  if (phaseText) meta.push(FlowH('span', { key: 'phase', className: 'rt-flow-card-chip' }, phaseText));
  if (severity) {
    meta.push(FlowH('span', { key: 'sev', className: 'rt-flow-card-chip rt-flow-card-sev', style: { borderColor: severity.color }, title: severity.text }, severity.text));
  } else if (confidence) {
    meta.push(FlowH('span', { key: 'conf', className: 'rt-flow-card-chip' }, flowT(ctx.lang, 'flow.confidence', 'Confidence') + ' ' + confidence));
  }
  if (node.asset) meta.push(FlowH('span', { key: 'asset', className: 'rt-flow-card-chip rt-flow-card-asset', title: String(node.asset) }, String(node.asset)));

  var aria = [flowTypeLabel(ctx.lang, type), title];
  if (statusText) aria.push(statusText);
  if (phaseText) aria.push(phaseText);
  if (severity) aria.push(severity.text);
  if (linkCount) aria.push(flowT(ctx.lang, 'flow.links', '{n} links', { n: linkCount, count: linkCount }));
  return FlowH('button', {
    key: 'stack-' + node.id,
    type: 'button',
    className: 'rt-flow-card' + (selected ? ' rt-flow-card-selected' : '') + (neighbor ? ' rt-flow-card-linked' : ''),
    'data-flow-node': node.id,
    'data-flow-type': type,
    'data-flow-status': String(node.status || ''),
    'aria-pressed': selected ? 'true' : 'false',
    'aria-label': aria.join(', '),
    ref: function (element) {
      if (element) ctx.refs.current[node.id] = element;
      else delete ctx.refs.current[node.id];
    },
    onClick: function (event) {
      if (event && event.stopPropagation) event.stopPropagation();
      ctx.onSelect(node.id);
    },
    onKeyDown: function (event) { ctx.onNodeKeyDown(event, node.id); },
    style: {
      '--rt-card-color': color,
      opacity: dim ? 0.45 : 1
    }
  },
    FlowH('span', { className: 'rt-flow-card-head', key: 'head' },
      FlowH('span', { className: 'rt-flow-card-type' }, flowTypeLabel(ctx.lang, type)),
      FlowH('span', { className: 'rt-flow-card-status', key: 'status' },
        FlowH('i', { className: 'rt-flow-dot', style: { background: flowStatusColor(node.status) }, 'aria-hidden': 'true' }),
        statusText || flowT(ctx.lang, 'common.unknown', 'unknown')
      )
    ),
    FlowH('span', { className: 'rt-flow-card-title', key: 'title', title: title }, title || '\u2014'),
    meta.length ? FlowH('span', { className: 'rt-flow-card-meta', key: 'meta' }, meta) : null,
    FlowH('span', { className: 'rt-flow-card-foot', key: 'foot' },
      FlowH('span', { className: 'rt-flow-card-links', key: 'links' },
        flowT(ctx.lang, 'flow.links', '{n} links', { n: linkCount, count: linkCount })
      ),
      node.updatedAt || node.createdAt
        ? FlowH('span', { className: 'rt-flow-card-time', key: 'time' }, flowTimeText(node.updatedAt || node.createdAt))
        : null
    )
  );
}

function flowEdgeElement(edge, ctx, showLabel) {
  var style = FLOW_EDGE_STYLES[edge.kind] || FLOW_EDGE_STYLES.parent;
  var dim = ctx.phaseFilter && (edge.fromPhase !== ctx.phaseFilter || edge.toPhase !== ctx.phaseFilter);
  var hovered = ctx.hoveredEdgeId === edge.id;
  var selectedEdge = Boolean(ctx.selectedId) && (edge.from === ctx.selectedId || edge.to === ctx.selectedId);
  var labelText = edge.label ? flowTruncateText(edge.label, 26) : flowEdgeLabel(ctx.lang, edge.kind);
  var labelWidth = Math.min(172, Math.max(38, labelText.length * 5.6 + 14));
  var show = Boolean(showLabel);
  return FlowH('g', {
    key: 'edge-' + edge.id,
    className: 'rt-flow-edge',
    'data-flow-edge': edge.id,
    'data-flow-edge-kind': edge.kind,
    style: {
      opacity: dim ? 0.16 : (hovered || selectedEdge ? 1 : 0.74),
      transition: 'opacity .14s ease'
    },
    onPointerEnter: function () { ctx.onHoverEdge(edge.id); },
    onPointerLeave: function () { ctx.onHoverEdge(null, edge.id); }
  },
    FlowH('title', null, flowEdgeLabel(ctx.lang, edge.kind) + ': ' + String(edge.fromTitle || '') + ' \u2192 ' + String(edge.toTitle || '')),
    FlowH('path', { className: 'rt-flow-edge-hit', d: edge.d, fill: 'none' }),
    FlowH('path', {
      d: edge.d,
      fill: 'none',
      stroke: hovered || selectedEdge ? FLOW_ACCENT : style.color,
      strokeWidth: hovered ? 2.2 : (selectedEdge ? 1.9 : style.sw),
      strokeDasharray: style.dash || undefined,
      strokeLinecap: 'round',
      strokeLinejoin: 'round',
      markerEnd: style.arrow ? 'url(#' + ctx.uid + '-arrow-' + edge.kind + ')' : undefined,
      'aria-hidden': 'true',
      style: { transition: 'stroke .14s ease,stroke-width .14s ease,opacity .14s ease' }
    }),
    show ? FlowH('g', { key: 'label', className: 'rt-flow-edge-label', 'aria-hidden': 'true' },
      FlowH('rect', {
        x: edge.mx - labelWidth / 2,
        y: edge.my - 9,
        width: labelWidth,
        height: 18,
        rx: 6,
        fill: FLOW_LABEL_BG,
        stroke: FLOW_NODE_BORDER,
        strokeWidth: 0.8
      }),
      FlowH('text', {
        x: edge.mx,
        y: edge.my + 3.5,
        textAnchor: 'middle',
        fontSize: 10,
        fontWeight: 550,
        fill: FLOW_TEXT
      }, labelText)
    ) : null
  );
}

/* ------------------------------------------------------------------ FlowGraph */

function FlowGraph(props) {
  var snapshot = props && props.snapshot || {};
  var phaseFilter = props && props.phaseFilter || null;
  var selectedId = props && props.selectedId || null;
  var onSelect = props && props.onSelect;
  var lang = props && props.lang || snapshot.lang || 'en';

  var stageRef = FlowReact.useRef(null);
  var svgRef = FlowReact.useRef(null);
  var nodeElsRef = FlowReact.useRef({});
  var stackElsRef = FlowReact.useRef({});
  var stackScrollRef = FlowReact.useRef(null);
  var rafRef = FlowReact.useRef(0);
  var pendingRef = FlowReact.useRef(null);
  var dragRef = FlowReact.useRef(null);
  var interactedRef = FlowReact.useRef(false);
  var uidRef = FlowReact.useRef(null);
  var sizeRef = FlowReact.useRef({ w: 960, h: 540 });
  var viewRef = FlowReact.useRef({ k: 1, x: 0, y: 0 });

  var sizeState = FlowReact.useState({ w: 960, h: 540 });
  var size = sizeState[0];
  var setSize = sizeState[1];
  var viewState = FlowReact.useState({ k: 1, x: 0, y: 0 });
  var view = viewState[0];
  var setView = viewState[1];
  var hoverState = FlowReact.useState(null);
  var hoverEdgeId = hoverState[0];
  var setHoverEdgeId = hoverState[1];
  var legendState = FlowReact.useState(false);
  var legendOpen = legendState[0];
  var setLegendOpen = legendState[1];
  var reducedState = FlowReact.useState(false);
  var reduced = reducedState[0];
  var setReduced = reducedState[1];
  var dragState = FlowReact.useState(false);
  var dragging = dragState[0];
  var setDragging = dragState[1];
  var expandedState = FlowReact.useState(false);
  var expanded = expandedState[0];
  var setExpanded = expandedState[1];
  var stackZoomState = FlowReact.useState(1);
  var stackZoom = stackZoomState[0];
  var setStackZoom = stackZoomState[1];

  sizeRef.current = size;
  viewRef.current = view;
  if (uidRef.current === null) {
    FLOW_SEQ += 1;
    uidRef.current = 'rtflow' + FLOW_SEQ;
  }
  var uid = uidRef.current;
  var legendId = uid + '-legend';

  var nodesSig = flowSignature(snapshot.nodes || [], snapshot.edges || []);

  /* Layout is memoised on the node/edge signature so a polling snapshot that did not change
     never recomputes coordinates. The collapse state is part of the key so expanding a
     column re-lays out once, deliberately. */
  var layout = FlowReact.useMemo(function () {
    var all = (snapshot.nodes || []).filter(Boolean);
    var byId = {};
    all.forEach(function (node) { byId[node.id] = true; });
    var edges = (snapshot.edges || []).filter(function (edge) {
      return edge && byId[edge.from] && byId[edge.to];
    });
    var base = flowLayout(all, edges, all.length >= 60, {
      maxPerColumn: expanded ? 0 : FLOW_COL_MAX
    });
    return {
      nodes: base.nodes,
      edges: base.edges,
      columns: base.columns,
      order: base.order,
      bounds: base.bounds,
      nodeW: base.nodeW,
      nodeH: base.nodeH,
      key: base.key,
      hiddenNodes: base.hiddenNodes,
      hiddenColumns: base.hiddenColumns,
      globalHidden: base.globalHidden
    };
  }, [nodesSig, expanded]);

  /* The stacked model is always available; the breakpoint only decides which
     one is rendered. Keeping the hook unconditional preserves hook order when
     the pane crosses the breakpoint. */
  var stackLayout = FlowReact.useMemo(function () {
    var all = (snapshot.nodes || []).filter(Boolean);
    var byId = {};
    all.forEach(function (node) { byId[node.id] = true; });
    var edges = (snapshot.edges || []).filter(function (edge) {
      return edge && byId[edge.from] && byId[edge.to];
    });
    return flowStackLayout(all, edges, size.w, {
      maxPerSection: expanded ? 0 : FLOW_COL_MAX,
      lang: lang
    });
  }, [nodesSig, expanded, Math.round(size.w), lang]);

  var stackMode = size.w < FLOW_COLUMNS_MIN_W;
  var selectedNodeId = selectedId || null;

  /* ---- viewport plumbing */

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
    var nextScale = flowClamp(current.k * factor, FLOW_MIN_K, FLOW_MAX_K);
    if (Math.abs(nextScale - current.k) < 0.0005) return;
    var ratio = nextScale / current.k;
    interactedRef.current = true;
    scheduleView({
      k: nextScale,
      x: centerX - (centerX - current.x) * ratio,
      y: centerY - (centerY - current.y) * ratio
    });
  }

  function zoomFromCenter(factor) {
    var box = sizeRef.current;
    zoomAt(factor, (box.w || 960) / 2, (box.h || 540) / 2);
  }

  function fitNow() {
    if (!layout.nodes.length) return;
    interactedRef.current = false;
    setView(flowFitView(sizeRef.current, layout.bounds, FLOW_MIN_K));
  }

  function stackZoomBy(factor) {
    setStackZoom(function (value) {
      return flowClamp(value * factor, 0.8, 1.3);
    });
  }

  function stackFit() {
    setStackZoom(1);
    var element = stackScrollRef.current;
    if (element && typeof element.scrollTo === 'function') {
      try { element.scrollTo({ top: 0, left: 0, behavior: 'auto' }); } catch (error) { element.scrollTop = 0; }
    } else if (element) {
      element.scrollTop = 0;
    }
  }

  function selectNode(id) {
    if (typeof onSelect === 'function') {
      try { onSelect(id); } catch (error) { /* host selection handler is best effort */ }
    }
  }

  function handleNodeKeyDown(event, id) {
    if (!event) return;
    var key = event.key;
    var handled = false;
    if (key === 'Enter' || key === ' ' || key === 'Spacebar') {
      handled = true;
      selectNode(id);
    } else if (key === 'Escape') {
      handled = true;
      selectNode(null);
    } else {
      var list = layout.order;
      var index = list.indexOf(id);
      var next = -1;
      if (key === 'ArrowRight' || key === 'ArrowDown') next = index + 1;
      else if (key === 'ArrowLeft' || key === 'ArrowUp') next = index - 1;
      else if (key === 'Home') next = 0;
      else if (key === 'End') next = list.length - 1;
      if (next >= 0 || key === 'Home' || key === 'End') {
        handled = true;
        if (next < 0) next = 0;
        if (next > list.length - 1) next = list.length - 1;
        var target = nodeElsRef.current[list[next]];
        if (target && typeof target.focus === 'function') {
          try { target.focus(); } catch (error) { /* focus is best effort */ }
        }
      }
    }
    if (handled) {
      event.preventDefault();
      event.stopPropagation();
    }
  }

  function handleStackNodeKeyDown(event, id) {
    if (!event) return;
    var key = event.key;
    var handled = false;
    if (key === 'Enter' || key === ' ' || key === 'Spacebar') {
      handled = true;
      selectNode(id);
    } else if (key === 'Escape') {
      handled = true;
      selectNode(null);
    } else {
      var list = stackLayout.order;
      var index = list.indexOf(id);
      var next = -1;
      if (key === 'ArrowRight' || key === 'ArrowDown') next = index + 1;
      else if (key === 'ArrowLeft' || key === 'ArrowUp') next = index - 1;
      else if (key === 'Home') next = 0;
      else if (key === 'End') next = list.length - 1;
      if (next >= 0 || key === 'Home' || key === 'End') {
        handled = true;
        if (next < 0) next = 0;
        if (next > list.length - 1) next = list.length - 1;
        var target = stackElsRef.current[list[next]];
        if (target && typeof target.focus === 'function') {
          try { target.focus(); } catch (error) { /* focus is best effort */ }
        }
      }
    }
    if (handled) {
      event.preventDefault();
      event.stopPropagation();
    }
  }

  function handleSvgKeyDown(event) {
    if (!event) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      selectNode(null);
      return;
    }
    if (event.key === '+' || event.key === '=') {
      event.preventDefault();
      zoomFromCenter(1.18);
      return;
    }
    if (event.key === '-' || event.key === '_') {
      event.preventDefault();
      zoomFromCenter(1 / 1.18);
      return;
    }
    if (event.key === '0') {
      event.preventDefault();
      fitNow();
      return;
    }
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown' || event.key === 'Home') {
      var first = layout.order[0];
      if (!first) return;
      event.preventDefault();
      var target = nodeElsRef.current[first];
      if (target && typeof target.focus === 'function') {
        try { target.focus(); } catch (error) { /* focus is best effort */ }
      }
    }
  }

  function handlePointerDown(event) {
    if (!event) return;
    if (event.pointerType === 'mouse' && event.button !== 0) return;
    var target = event.target;
    if (target && typeof target.closest === 'function' && target.closest('[data-flow-node]')) return;
    dragRef.current = {
      x: event.clientX,
      y: event.clientY,
      vx: viewRef.current.x,
      vy: viewRef.current.y
    };
    setDragging(true);
    if (event.currentTarget && event.currentTarget.setPointerCapture && event.pointerId !== undefined) {
      try { event.currentTarget.setPointerCapture(event.pointerId); } catch (error) { /* capture is optional */ }
    }
  }

  function handlePointerMove(event) {
    var drag = dragRef.current;
    if (!drag) return;
    var dx = event.clientX - drag.x;
    var dy = event.clientY - drag.y;
    interactedRef.current = true;
    scheduleView({ k: viewRef.current.k, x: drag.vx + dx, y: drag.vy + dy });
  }

  function handlePointerUp(event) {
    if (!dragRef.current) return;
    dragRef.current = null;
    setDragging(false);
    if (event && event.currentTarget && event.currentTarget.releasePointerCapture && event.pointerId !== undefined) {
      try { event.currentTarget.releasePointerCapture(event.pointerId); } catch (error) { /* capture is optional */ }
    }
  }

  /* ---- effects */

  FlowReact.useEffect(function () {
    return function () {
      if (rafRef.current && typeof window !== 'undefined' && typeof window.cancelAnimationFrame === 'function') {
        window.cancelAnimationFrame(rafRef.current);
        rafRef.current = 0;
      }
    };
  }, []);

  FlowReact.useEffect(function () {
    var element = stageRef.current;
    if (!element) return undefined;
    function measure() {
      if (!element || typeof element.getBoundingClientRect !== 'function') return;
      var rect = element.getBoundingClientRect();
      var w = Math.max(240, Math.round(rect.width));
      var h = Math.max(220, Math.round(rect.height));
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

  /* Fit on mount and when the node/edge set changes, never on a status-only
     poll. Resizes keep the operator's view unless they never interacted. */
  FlowReact.useEffect(function () {
    if (!layout.nodes.length) return;
    interactedRef.current = false;
    setView(flowDefaultView(sizeRef.current, layout.bounds));
  }, [layout.key]);

  FlowReact.useEffect(function () {
    if (interactedRef.current) return;
    if (!size.w || !size.h || !layout.nodes.length) return;
    setView(flowDefaultView(sizeRef.current, layout.bounds));
  }, [size.w, size.h]);

  FlowReact.useEffect(function () {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return undefined;
    var query = window.matchMedia('(prefers-reduced-motion: reduce)');
    function sync() {
      setReduced(!!query.matches);
    }
    sync();
    if (typeof query.addEventListener === 'function') query.addEventListener('change', sync);
    else if (typeof query.addListener === 'function') query.addListener(sync);
    return function () {
      if (typeof query.removeEventListener === 'function') query.removeEventListener('change', sync);
      else if (typeof query.removeListener === 'function') query.removeListener(sync);
    };
  }, []);

  /* Wheel zoom needs a non-passive listener so the pane does not scroll the page. */
  FlowReact.useEffect(function () {
    var element = stageRef.current;
    if (!element || typeof element.addEventListener !== 'function') return undefined;
    function onWheel(event) {
      if (!event) return;
      event.preventDefault();
      var rect = typeof element.getBoundingClientRect === 'function' ? element.getBoundingClientRect() : { left: 0, top: 0 };
      var factor = Math.exp(-(event.deltaY || 0) * 0.0015);
      if (!isFinite(factor) || factor <= 0) return;
      zoomAt(factor, (event.clientX || 0) - rect.left, (event.clientY || 0) - rect.top);
    }
    element.addEventListener('wheel', onWheel, { passive: false });
    return function () {
      if (typeof element.removeEventListener === 'function') element.removeEventListener('wheel', onWheel);
    };
  }, []);

  /* ---- derived render data */

  var filterLabel = '';
  if (phaseFilter) {
    filterLabel = String(phaseFilter);
    var phases = snapshot.phases || [];
    for (var p = 0; p < phases.length; p++) {
      if (phases[p] && phases[p].id === phaseFilter) {
        filterLabel = String(phases[p].name || phases[p].title || phases[p].id);
        break;
      }
    }
    if (filterLabel === String(phaseFilter)) {
      for (var pf = 0; pf < layout.nodes.length; pf++) {
        var candidate = layout.nodes[pf].node;
        if (candidate.phase === phaseFilter && candidate.phaseName) {
          filterLabel = String(candidate.phaseName);
          break;
        }
      }
    }
    if (filterLabel === String(phaseFilter)) {
      filterLabel = flowT(lang, 'phase.' + phaseFilter, '') || flowHumanize(phaseFilter);
    }
  }

  var gridPattern = FlowH('pattern', {
    key: 'grid',
    id: uid + '-grid',
    width: 24,
    height: 24,
    patternUnits: 'userSpaceOnUse'
  }, FlowH('circle', {
    cx: 1,
    cy: 1,
    r: 1,
    fill: 'var(--dsw-alias-label-tertiary, rgba(127,127,127,.45))',
    fillOpacity: 0.55
  }));

  var defs = FlowH('defs', { key: 'defs' },
    [gridPattern].concat(FLOW_EDGE_KINDS.map(function (kind) {
      var style = FLOW_EDGE_STYLES[kind];
      return FlowH('marker', {
        key: kind,
        id: uid + '-arrow-' + kind,
        viewBox: '0 0 10 10',
        refX: 8.6,
        refY: 5,
        markerWidth: 6.5,
        markerHeight: 6.5,
        orient: 'auto',
        markerUnits: 'strokeWidth'
      },
        FlowH('path', {
          d: 'M 1 1.6 L 8.4 5 L 1 8.4',
          fill: 'none',
          stroke: style.color,
          strokeWidth: 1.4,
          strokeLinecap: 'round',
          strokeLinejoin: 'round'
        })
      );
    }))
  );

  var columnHeads = layout.columns.map(function (column) {
    var color = flowTypeColor(column.type);
    var countText = String(column.count) + (column.hidden ? '+' + String(column.hidden) : '');
    var pillW = Math.max(22, countText.length * 6 + 12);
    var label = flowTypeLabel(lang, column.type);
    return FlowH('g', {
      key: 'col-' + column.type,
      className: 'rt-flow-column-head',
      'data-flow-column': column.type,
      role: 'group',
      'aria-label': label + ': ' + String(column.count) + (column.hidden ? ' (' + String(column.hidden) + ' hidden)' : '')
    },
      column.count ? FlowH('rect', {
        key: 'band',
        className: 'rt-flow-col-band',
        x: column.x - 6,
        y: column.bodyY - 8,
        width: column.w + 12,
        height: column.bodyH + 16,
        rx: 14,
        fill: column.tint,
        fillOpacity: 0.045
      }) : null,
      FlowH('rect', {
        key: 'head-bg',
        className: 'rt-flow-col-head-bg',
        x: column.x - 6,
        y: FLOW_PAD - 4,
        width: column.w + 12,
        height: FLOW_HEADER_H - 8,
        rx: 10,
        fill: color,
        fillOpacity: 0.07,
        stroke: color,
        strokeOpacity: 0.18
      }),
      FlowH('circle', { key: 'dot', cx: column.x + 5, cy: FLOW_PAD + 12, r: 3.5, fill: color, 'aria-hidden': 'true' }),
      FlowH('text', {
        key: 'label',
        x: column.x + 15,
        y: FLOW_PAD + 16,
        fill: FLOW_TEXT,
        fontSize: 11.5,
        fontWeight: 650,
        letterSpacing: '.01em'
      }, label),
      FlowH('rect', {
        key: 'count-bg',
        x: column.x + column.w + 6 - pillW,
        y: FLOW_PAD + 3,
        width: pillW,
        height: 18,
        rx: 9,
        fill: color,
        fillOpacity: 0.16,
        stroke: color,
        strokeOpacity: 0.4
      }),
      FlowH('text', {
        key: 'count',
        x: column.x + column.w + 6 - pillW / 2,
        y: FLOW_PAD + 15.5,
        fill: color,
        fontSize: 9.5,
        fontWeight: 700,
        textAnchor: 'middle',
        style: { fontVariantNumeric: 'tabular-nums' }
      }, countText),
      column.phase ? FlowH('text', {
        key: 'phase',
        x: column.x + 15,
        y: FLOW_PAD + 31,
        fill: FLOW_FAINT,
        fontSize: 8.5
      }, flowTruncateText(flowPhaseName(snapshot, { phase: column.phase }, lang) || flowHumanize(column.phase), 26)) : null
    );
  });

  var hoveredEdge = null;
  for (var he = 0; he < layout.edges.length; he += 1) {
    if (layout.edges[he].id === hoverEdgeId) { hoveredEdge = layout.edges[he]; break; }
  }
  var endpointIds = {};
  if (hoveredEdge) {
    endpointIds[hoveredEdge.from] = true;
    endpointIds[hoveredEdge.to] = true;
  }

  /* With a small graph, labels for every edge are readable; on a dense graph
     they appear on hover or for the selected node, so the lanes stay clean. */
  var showAllLabels = layout.edges.length <= 8 && view.k >= 0.6 && !phaseFilter;
  var neighborIds = {};
  if (selectedNodeId) {
    (snapshot.edges || []).forEach(function (edge) {
      if (!edge) return;
      if (edge.from === selectedNodeId) neighborIds[edge.to] = true;
      else if (edge.to === selectedNodeId) neighborIds[edge.from] = true;
    });
  }

  var edgeEls = layout.edges.map(function (edge) {
    var incident = Boolean(selectedNodeId) && (edge.from === selectedNodeId || edge.to === selectedNodeId);
    var visible = hoverEdgeId === edge.id || incident || showAllLabels;
    return flowEdgeElement(edge, {
      lang: lang,
      phaseFilter: phaseFilter,
      hoveredEdgeId: hoverEdgeId,
      selectedId: selectedNodeId,
      uid: uid,
      onHoverEdge: function (id, onlyIfCurrent) {
        setHoverEdgeId(function (current) {
          if (onlyIfCurrent && current !== onlyIfCurrent) return current;
          return id;
        });
      }
    }, visible);
  });

  var nodeEls = layout.nodes.map(function (item) {
    return flowNodeElement(item, {
      lang: lang,
      snapshot: snapshot,
      phaseFilter: phaseFilter,
      selectedId: selectedNodeId,
      hoveredEdgeId: hoverEdgeId,
      endpointIds: endpointIds,
      reduced: reduced,
      refs: nodeElsRef,
      onSelect: selectNode,
      onNodeKeyDown: handleNodeKeyDown
    });
  });

  var stackSectionEls = stackLayout.sections.map(function (section) {
    var color = flowTypeColor(section.type);
    var outgoing = {};
    var incoming = {};
    stackLayout.edges.forEach(function (edge) {
      if (edge.fromType === section.type) {
        var outKey = edge.toType + '|' + edge.kind;
        outgoing[outKey] = (outgoing[outKey] || 0) + 1;
      }
      if (edge.toType === section.type) {
        var inKey = edge.fromType + '|' + edge.kind;
        incoming[inKey] = (incoming[inKey] || 0) + 1;
      }
    });
    var links = [];
    Object.keys(outgoing).sort().slice(0, 2).forEach(function (key) {
      var parts = key.split('|');
      links.push(FlowH('span', {
        key: 'out-' + key,
        className: 'rt-flow-section-link',
        title: String(outgoing[key]) + ' ' + flowEdgeLabel(lang, parts[1]) + ' → ' + flowTypeLabel(lang, parts[0])
      }, String(outgoing[key]) + ' → ' + flowTypeLabel(lang, parts[0])));
    });
    Object.keys(incoming).sort().slice(0, 2).forEach(function (key) {
      var parts = key.split('|');
      links.push(FlowH('span', {
        key: 'in-' + key,
        className: 'rt-flow-section-link',
        title: String(incoming[key]) + ' ' + flowEdgeLabel(lang, parts[1]) + ' ← ' + flowTypeLabel(lang, parts[0])
      }, '← ' + String(incoming[key]) + ' ' + flowTypeLabel(lang, parts[0])));
    });
    var sectionNodes = section.nodes.map(function (item) {
      return flowStackCard(item, {
        lang: lang,
        snapshot: snapshot,
        phaseFilter: phaseFilter,
        selectedId: selectedNodeId,
        neighborIds: neighborIds,
        linksById: stackLayout.linksById,
        refs: stackElsRef,
        onSelect: selectNode,
        onNodeKeyDown: handleStackNodeKeyDown
      });
    });
    return FlowH('section', {
      key: 'section-' + section.type,
      className: 'rt-flow-section',
      'data-flow-section': section.type,
      style: { '--rt-section-color': color, '--rt-section-cols': String(section.columns) },
      'aria-label': flowTypeLabel(lang, section.type) + ': ' + String(section.total) + (section.hidden ? ' (' + String(section.hidden) + ' hidden)' : '')
    },
      FlowH('div', { className: 'rt-flow-section-head' },
        FlowH('i', { className: 'rt-flow-dot', style: { background: color }, 'aria-hidden': 'true' }),
        FlowH('span', { className: 'rt-flow-section-title' }, flowTypeLabel(lang, section.type)),
        FlowH('span', { className: 'rt-flow-section-count' },
          String(section.count) + (section.hidden ? ' / ' + String(section.total) : '')),
        links.length ? FlowH('span', { className: 'rt-flow-section-links' }, links) : null
      ),
      sectionNodes.length
        ? FlowH('div', { className: 'rt-flow-section-grid' }, sectionNodes)
        : FlowH('p', { className: 'rt-flow-section-empty' },
          flowT(lang, 'flow.sectionEmpty', 'No {type} in this graph yet', { type: flowTypeLabel(lang, section.type).toLowerCase() }))
    );
  });

  var columnChips = layout.columns.map(function (column) {
    return FlowH('span', { key: 'chip-' + column.type, className: 'rt-flow-colchip' },
      FlowH('i', { className: 'rt-flow-dot', style: { background: flowTypeColor(column.type) }, 'aria-hidden': 'true' }),
      flowTypeLabel(lang, column.type),
      FlowH('b', null, String(column.count) + (column.hidden ? '+' + String(column.hidden) : ''))
    );
  });

  var zoomPercent = Math.round(view.k * 100);
  var visibleNodeCount = stackMode ? stackLayout.nodes.length : layout.nodes.length;
  var visibleEdgeCount = stackMode ? stackLayout.edges.length : layout.edges.length;
  var hasNodes = visibleNodeCount > 0;
  var offscreenColumns = stackMode ? 0 : layout.columns.filter(function (column) {
    return column.count > 0 && (column.x + column.w) * view.k + view.x > size.w + 1;
  }).length;
  var hiddenNodes = (stackMode ? stackLayout.hiddenNodes : layout.hiddenNodes) || 0;
  var graphWider = !stackMode && layout.bounds.width * view.k > Math.max(1, size.w - 16);

  var stage;
  if (!hasNodes) {
    stage = FlowH('div', { className: 'rt-flow-empty', role: 'status', key: 'empty' },
      FlowH('svg', { width: 54, height: 54, viewBox: '0 0 54 54', 'aria-hidden': 'true' },
        FlowH('circle', {
          cx: 27,
          cy: 27,
          r: 19,
          fill: 'none',
          stroke: 'var(--dsw-alias-border-l3, rgba(127,127,127,.5))',
          strokeWidth: 1.5,
          strokeDasharray: '3 5'
        }),
        FlowH('circle', { cx: 14, cy: 27, r: 3.5, fill: flowTypeColor('goal') }),
        FlowH('circle', { cx: 40, cy: 18, r: 3.5, fill: flowTypeColor('fact') }),
        FlowH('circle', { cx: 40, cy: 36, r: 3.5, fill: flowTypeColor('finding') })
      ),
      FlowH('div', { className: 'rt-flow-empty-title' }, flowT(lang, 'flow.empty', 'No graph yet')),
      FlowH('p', { className: 'rt-flow-empty-hint' },
        flowT(lang, 'flow.emptyHint', 'Start by capturing a goal, then let recon and enumeration add facts and findings. Nodes appear here as the engagement progresses.')
      ),
      FlowH('div', { className: 'rt-flow-empty-types' }, FLOW_NODE_TYPES.map(function (type) {
        return FlowH('span', { key: type, className: 'rt-flow-empty-type' },
          FlowH('i', { className: 'rt-flow-dot', style: { background: flowTypeColor(type) }, 'aria-hidden': 'true' }),
          flowTypeLabel(lang, type)
        );
      }))
    );
  } else if (stackMode) {
    stage = FlowH('div', {
      key: 'stack',
      ref: stackScrollRef,
      className: 'rt-flow-stack',
      role: 'group',
      'aria-label': flowT(lang, 'flow.title', 'Flow graph'),
      style: stackZoom === 1 ? null : { zoom: stackZoom }
    }, stackSectionEls);
  } else {
    stage = [
      FlowH('div', { key: 'colchips', className: 'rt-flow-colchips', 'aria-hidden': 'true' }, columnChips),
      FlowH('svg', {
        key: 'svg',
        ref: svgRef,
        className: 'rt-flow-svg' + (dragging ? ' rt-flow-panning' : ''),
        viewBox: '0 0 ' + Math.max(1, Math.round(size.w)) + ' ' + Math.max(1, Math.round(size.h)),
        preserveAspectRatio: 'xMidYMid meet',
        role: 'application',
        'aria-label': flowT(lang, 'flow.title', 'Flow graph'),
        'aria-keyshortcuts': '+ - 0',
        tabIndex: 0,
        onPointerDown: handlePointerDown,
        onPointerMove: handlePointerMove,
        onPointerUp: handlePointerUp,
        onPointerCancel: handlePointerUp,
        onKeyDown: handleSvgKeyDown
      },
        defs,
        FlowH('g', {
          key: 'world',
          transform: 'translate(' + flowRound(view.x) + ' ' + flowRound(view.y) + ') scale(' + view.k.toFixed(4) + ')'
        },
          FlowH('rect', {
            key: 'grid-fill',
            x: 0,
            y: 0,
            width: layout.bounds.width,
            height: layout.bounds.height,
            fill: 'url(#' + uid + '-grid)',
            'aria-hidden': 'true'
          }),
          columnHeads,
          edgeEls,
          nodeEls
        )
      ),
      graphWider ? FlowH('div', { key: 'panhint', className: 'rt-flow-hint', 'aria-hidden': 'true' },
        flowT(lang, 'flow.panHint', 'Drag to pan · scroll to zoom')) : null,
      offscreenColumns > 0 ? FlowH('button', {
        key: 'offscreen',
        type: 'button',
        className: 'rt-flow-btn rt-flow-offscreen',
        onClick: fitNow,
        title: flowT(lang, 'flow.offscreenHint', 'Fit all columns to reveal the rest of the graph'),
        'aria-label': flowT(lang, 'flow.offscreenHint', 'Fit all columns to reveal the rest of the graph')
      }, flowT(lang, offscreenColumns === 1 ? 'flow.offscreenOne' : 'flow.offscreen', '→ {n} more columns', { n: offscreenColumns, count: offscreenColumns })) : null
    ];
  }

  var globalHidden = (stackMode ? stackLayout.globalHidden : layout.globalHidden) || 0;
  var moreNote = null;
  if (globalHidden > 0) {
    moreNote = FlowH('div', { className: 'rt-flow-more', key: 'more', role: 'status' },
      FlowH('span', { key: 'n' }, flowT(lang, 'flow.more', '+{n} more', { n: globalHidden, count: globalHidden }))
    );
  }

  return FlowH('div', {
    className: 'rt-flow-root' + (reduced ? ' rt-flow-no-motion' : ''),
    role: 'group',
    'aria-label': flowT(lang, 'flow.title', 'Flow graph'),
    'data-rt-flow': 'graph'
  },
    FlowH(FlowStyles, { key: 'styles' }),
    FlowH('div', { className: 'rt-flow-toolbar', key: 'toolbar' },
      FlowH('div', { className: 'rt-flow-title' },
        FlowH('span', null, flowT(lang, 'flow.title', 'Flow graph')),
        FlowH('span', {
          className: 'rt-flow-count',
          'aria-label': String(visibleNodeCount) + ' nodes, ' + String(visibleEdgeCount) + ' edges'
        }, String(visibleNodeCount) + ' \u00b7 ' + String(visibleEdgeCount)),
        stackMode ? FlowH('span', {
          key: 'mode',
          className: 'rt-flow-count',
          title: flowT(lang, 'flow.stackHint', 'Stacked layout keeps every card readable in a narrow pane')
        }, flowT(lang, 'flow.stack', 'stacked')) : null
      ),
      phaseFilter ? FlowH('span', {
        className: 'rt-flow-filter-chip',
        key: 'filter',
        title: flowT(lang, 'flow.filtered', 'Filtered') + ': ' + filterLabel
      }, flowT(lang, 'flow.filtered', 'Filtered') + ': ' + filterLabel) : null,
      FlowH('div', { className: 'rt-flow-controls' },
        FlowH('button', {
          type: 'button',
          className: 'rt-flow-btn',
          onClick: stackMode ? function () { stackZoomBy(1 / 1.12); } : function () { zoomFromCenter(1 / 1.2); },
          disabled: !hasNodes,
          'aria-label': flowT(lang, 'flow.zoomOut', 'Zoom out'),
          title: flowT(lang, 'flow.zoomOut', 'Zoom out')
        }, '\u2212'),
        FlowH('span', { className: 'rt-flow-zoom', 'aria-label': (stackMode ? Math.round(stackZoom * 100) : zoomPercent) + '%' },
          (stackMode ? Math.round(stackZoom * 100) : zoomPercent) + '%'),
        FlowH('button', {
          type: 'button',
          className: 'rt-flow-btn',
          onClick: stackMode ? function () { stackZoomBy(1.12); } : function () { zoomFromCenter(1.2); },
          disabled: !hasNodes,
          'aria-label': flowT(lang, 'flow.zoomIn', 'Zoom in'),
          title: flowT(lang, 'flow.zoomIn', 'Zoom in')
        }, '+'),
        FlowH('button', {
          type: 'button',
          className: 'rt-flow-btn',
          onClick: stackMode ? stackFit : fitNow,
          disabled: !hasNodes,
          'aria-label': flowT(lang, 'flow.fit', 'Fit'),
          title: stackMode
            ? flowT(lang, 'flow.stackFitHint', 'Reset the stacked zoom and return to the first section')
            : flowT(lang, 'flow.fitHint', 'Fit the whole graph, including every column')
        }, flowT(lang, 'flow.fit', 'Fit'))
      ),
      hiddenNodes ? FlowH('button', {
        key: 'expand',
        type: 'button',
        className: 'rt-flow-btn',
        onClick: function () { setExpanded(function (value) { return !value; }); },
        'aria-pressed': expanded ? 'true' : 'false',
        'aria-label': expanded
          ? flowT(lang, 'flow.compact', 'Compact columns')
          : flowT(lang, 'flow.expand', 'Show all nodes'),
        title: expanded
          ? flowT(lang, 'flow.compact', 'Compact columns')
          : flowT(lang, 'flow.expand', 'Show all nodes')
      }, expanded
        ? flowT(lang, 'flow.compact', 'Compact')
        : flowT(lang, 'flow.expand', 'Show all')) : null,
      FlowH('button', {
        type: 'button',
        className: 'rt-flow-btn',
        onClick: function () { setLegendOpen(function (value) { return !value; }); },
        disabled: !hasNodes,
        'aria-expanded': legendOpen ? 'true' : 'false',
        'aria-controls': legendId,
        'aria-label': flowT(lang, 'flow.legend', 'Legend'),
        title: flowT(lang, 'flow.legend', 'Legend')
      }, flowT(lang, 'flow.legend', 'Legend'))
    ),
    FlowH('div', { className: 'rt-flow-stage', key: 'stage', ref: stageRef },
      stage,
      moreNote,
      legendOpen ? FlowH(FlowLegend, { key: 'legend', lang: lang, id: legendId }) : null
    )
  );
}

/* ------------------------------------------------------------------ NodeInspector */

function flowFindToolRun(snapshot, toolRunId) {
  if (!toolRunId) return null;
  var runs = (snapshot && snapshot.toolRuns) || [];
  for (var i = 0; i < runs.length; i++) {
    if (runs[i] && String(runs[i].id) === String(toolRunId)) return runs[i];
  }
  return null;
}

function flowFindFinding(snapshot, node) {
  if (!node) return null;
  var findings = (snapshot && snapshot.findings) || [];
  for (var i = 0; i < findings.length; i++) {
    if (findings[i] && String(findings[i].id) === String(node.id)) return findings[i];
  }
  return null;
}

function flowFindNode(snapshot, id) {
  var nodes = (snapshot && snapshot.nodes) || [];
  for (var i = 0; i < nodes.length; i++) {
    if (nodes[i] && String(nodes[i].id) === String(id)) return nodes[i];
  }
  return null;
}

function flowField(primary, secondary, name) {
  var value = primary ? primary[name] : null;
  if (value !== null && value !== undefined && value !== '') return value;
  return secondary ? secondary[name] : null;
}

function flowInspectorChip(text, key, tone) {
  if (text === null || text === undefined || text === '') return null;
  return FlowH('span', {
    key: key,
    className: 'rt-inspector-chip',
    style: tone ? { borderColor: tone.border, background: tone.background } : null
  }, text);
}

function flowInspectorRow(label, value, key) {
  if (value === null || value === undefined || value === '' || value === false) return null;
  return FlowH('div', { className: 'rt-inspector-row', key: key },
    FlowH('span', { className: 'rt-inspector-label' }, label),
    FlowH('span', { className: 'rt-inspector-value' }, value)
  );
}

function flowSectionTitle(text) {
  return FlowH('div', { className: 'rt-inspector-section-title' }, text);
}

function flowTagged(prefix, value) {
  var text = flowListValue(value);
  if (!text) return '';
  if (text.toUpperCase().indexOf(prefix.toUpperCase()) === 0) return text;
  return prefix + ' ' + text;
}

function NodeInspector(props) {
  var node = props && props.node || null;
  var snapshot = props && props.snapshot || {};
  var onClose = props && props.onClose;
  var onNavigate = props && props.onNavigate;
  var lang = props && props.lang || snapshot.lang || 'en';
  var drawerRef = FlowReact.useRef(null);
  var closeRef = FlowReact.useRef(null);

  function close() {
    if (typeof onClose === 'function') {
      try { onClose(); } catch (error) { /* close handler is best effort */ }
    }
  }

  FlowReact.useEffect(function () {
    var previous = typeof document !== 'undefined' ? document.activeElement : null;
    if (closeRef.current && typeof closeRef.current.focus === 'function') {
      try { closeRef.current.focus(); } catch (error) { /* focus is best effort */ }
    }
    return function () {
      if (previous && typeof previous.focus === 'function') {
        try { previous.focus(); } catch (error) { /* focus is best effort */ }
      }
    };
  }, [node && node.id ? node.id : '']);

  function trapFocus(event) {
    var root = drawerRef.current;
    if (!root || typeof root.querySelectorAll !== 'function') return;
    var focusables = root.querySelectorAll('button, [href], input, select, textarea, summary, [tabindex]:not([tabindex="-1"])');
    if (!focusables || !focusables.length) return;
    var first = focusables[0];
    var last = focusables[focusables.length - 1];
    var active = typeof document !== 'undefined' ? document.activeElement : null;
    if (event.shiftKey && active === first) {
      event.preventDefault();
      try { last.focus(); } catch (error) { /* focus is best effort */ }
    } else if (!event.shiftKey && active === last) {
      event.preventDefault();
      try { first.focus(); } catch (error) { /* focus is best effort */ }
    }
  }

  function handleKeyDown(event) {
    if (!event) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      close();
      return;
    }
    if (event.key === 'Tab') trapFocus(event);
  }

  var closeLabel = flowT(lang, 'inspector.close', 'Close');
  var typeLabel = node ? flowTypeLabel(lang, node.type) : '';
  var typeColor = node ? flowTypeColor(node.type) : FLOW_MUTED;
  var severity = node ? flowSeverity(node) : null;

  var head = [
    node ? FlowH('span', {
      key: 'type',
      className: 'rt-inspector-type',
      style: { borderColor: typeColor }
    },
      FlowH('i', { className: 'rt-flow-dot', style: { background: typeColor }, 'aria-hidden': 'true' }),
      typeLabel
    ) : FlowH('span', { key: 'type', className: 'rt-inspector-type' },
      flowT(lang, 'inspector.title', 'Node inspector')),
    FlowH('button', {
      key: 'close',
      ref: closeRef,
      type: 'button',
      className: 'rt-inspector-close',
      onClick: close,
      'aria-label': closeLabel,
      title: closeLabel
    }, '\u00d7')
  ];

  var body;
  if (!node) {
    body = FlowH('div', { className: 'rt-inspector-empty' },
      FlowH('div', null, flowT(lang, 'inspector.empty', 'Select a node to inspect it.'))
    );
  } else {
    var phaseName = flowPhaseName(snapshot, node);
    var confidence = flowConfidenceText(node);
    var toolRun = flowFindToolRun(snapshot, node.toolRunId);
    var finding = flowFindFinding(snapshot, node);
    var remediation = flowField(node, finding, 'remediation');
    var evidence = flowField(node, finding, 'evidence');
    var cvssVector = flowField(node, finding, 'cvssVector');
    var cwe = flowField(node, finding, 'cwe');
    var owasp = flowField(node, finding, 'owasp');
    var wstg = flowField(node, finding, 'wstg');
    var asset = flowField(node, finding, 'asset');

    var chips = [];
    if (severity) {
      chips.push(flowInspectorChip(severity.text, 'sev', { border: severity.color, background: severity.fill }));
      if (severity.cvss !== null) {
        chips.push(flowInspectorChip('CVSS ' + flowNumText(severity.cvss), 'cvss'));
      }
    }
    if (cwe) chips.push(flowInspectorChip(flowTagged('CWE', cwe), 'cwe'));
    if (owasp) chips.push(flowInspectorChip(flowTagged('OWASP', owasp), 'owasp'));
    if (wstg) chips.push(flowInspectorChip(flowTagged('WSTG', wstg), 'wstg'));

    var rows = [
      flowInspectorRow(flowT(lang, 'inspector.status', 'Status'), flowHumanize(node.status) || '\u2014', 'status'),
      flowInspectorRow(flowT(lang, 'inspector.phase', 'Phase'), phaseName || '\u2014', 'phase'),
      flowInspectorRow(flowT(lang, 'inspector.confidence', 'Confidence'), confidence || '\u2014', 'confidence'),
      flowInspectorRow(flowT(lang, 'inspector.asset', 'Asset'), asset ? String(asset) : '\u2014', 'asset'),
      flowInspectorRow(flowT(lang, 'inspector.created', 'Created'), flowTimeText(node.createdAt), 'created')
    ];

    var connectionSection = null;
    var incidentEdges = (snapshot.edges || []).filter(function (edge) {
      return edge && (String(edge.from) === String(node.id) || String(edge.to) === String(node.id));
    });
    if (incidentEdges.length) {
      var connectionRows = incidentEdges.slice(0, 40).map(function (edge, index) {
        var outgoing = String(edge.from) === String(node.id);
        var otherId = outgoing ? edge.to : edge.from;
        var other = flowFindNode(snapshot, otherId);
        var otherType = other && FLOW_NODE_TYPES.indexOf(other.type) >= 0 ? other.type : 'fact';
        var otherTypeColor = flowTypeColor(otherType);
        var content = [
          FlowH('i', { key: 'dot', className: 'rt-flow-dot', style: { background: otherTypeColor }, 'aria-hidden': 'true' }),
          FlowH('span', { key: 'dir', className: 'rt-inspector-connection-dir' }, (outgoing ? '→ ' : '← ') + flowEdgeLabel(lang, edge.kind)),
          FlowH('span', { key: 'type', className: 'rt-inspector-connection-type' }, flowTypeLabel(lang, otherType)),
          FlowH('span', { key: 'title', className: 'rt-inspector-connection-title' }, other ? String(other.title || '') : flowShortId(otherId))
        ];
        if (other && typeof onNavigate === 'function') {
          return FlowH('button', {
            key: 'conn-' + index,
            type: 'button',
            className: 'rt-inspector-connection',
            title: String(other.title || other.id || ''),
            onClick: function () { onNavigate(other.id); }
          }, content);
        }
        return FlowH('div', { key: 'conn-' + index, className: 'rt-inspector-connection' }, content);
      });
      connectionSection = FlowH('div', { className: 'rt-inspector-section', key: 'connections' },
        flowSectionTitle(flowT(lang, 'inspector.connections', 'Connections') + ' (' + String(incidentEdges.length) + ')'),
        FlowH('div', { className: 'rt-inspector-connections' }, connectionRows)
      );
    }

    var toolSection = null;
    if (node.toolRunId || toolRun) {
      var toolChildren = [];
      if (toolRun) {
        var toolMeta = [toolRun.tool, flowHumanize(toolRun.status), flowDurationText(toolRun.durationMs)];
        toolChildren.push(FlowH('div', { className: 'rt-inspector-sub', key: 'toolmeta' },
          toolMeta.filter(Boolean).join(' \u00b7 ')));
        toolChildren.push(flowInspectorRow(flowT(lang, 'inspector.command', 'Command'),
          FlowH('code', { className: 'rt-inspector-code' }, flowTruncateText(toolRun.command || '\u2014', 600)), 'command'));
        var exitText = toolRun.exitCode === null || toolRun.exitCode === undefined ? '\u2014' : String(toolRun.exitCode);
        toolChildren.push(flowInspectorRow(flowT(lang, 'inspector.exit', 'Exit code'), exitText, 'exit'));
        if (toolRun.stdout) {
          toolChildren.push(FlowH('div', { className: 'rt-inspector-field', key: 'output' },
            flowSectionTitle(flowT(lang, 'inspector.output', 'Output')),
            FlowH('pre', { className: 'rt-inspector-pre' }, flowTruncateText(toolRun.stdout, 1600))
          ));
        }
      } else {
        toolChildren.push(FlowH('div', { className: 'rt-inspector-sub', key: 'missing' }, flowShortId(node.toolRunId)));
      }
      toolSection = FlowH('div', { className: 'rt-inspector-section', key: 'toolrun' },
        flowSectionTitle(flowT(lang, 'inspector.toolRun', 'Tool run')),
        toolChildren
      );
    }

    var findingSection = null;
    if (remediation || evidence || cvssVector) {
      var findingChildren = [];
      if (remediation) {
        findingChildren.push(FlowH('div', { className: 'rt-inspector-field', key: 'remediation' },
          FlowH('div', { className: 'rt-inspector-label' }, flowT(lang, 'findings.remediation', 'Remediation')),
          FlowH('div', { className: 'rt-inspector-value' }, String(remediation))
        ));
      }
      if (evidence) {
        findingChildren.push(FlowH('div', { className: 'rt-inspector-field', key: 'evidence' },
          FlowH('div', { className: 'rt-inspector-label' }, flowT(lang, 'findings.evidence', 'Evidence')),
          FlowH('pre', { className: 'rt-inspector-pre' },
            typeof evidence === 'string' ? flowTruncateText(evidence, 1600) : flowSafeJson(evidence))
        ));
      }
      if (cvssVector) {
        findingChildren.push(FlowH('div', { className: 'rt-inspector-field', key: 'vector' },
          FlowH('div', { className: 'rt-inspector-label' }, flowT(lang, 'findings.vector', 'CVSS vector')),
          FlowH('code', { className: 'rt-inspector-code' }, String(cvssVector))
        ));
      }
      findingSection = FlowH('div', { className: 'rt-inspector-section', key: 'finding' },
        flowSectionTitle(severity ? typeLabel + ' \u00b7 ' + flowHumanize(severity.id) : typeLabel),
        findingChildren
      );
    }

    body = FlowH('div', { className: 'rt-inspector-body' },
      FlowH('h2', { className: 'rt-inspector-title' }, String(node.title || '')),
      FlowH('div', { className: 'rt-inspector-rows' }, rows),
      chips.length ? FlowH('div', { className: 'rt-inspector-chips' }, chips) : null,
      connectionSection,
      toolSection,
      findingSection,
      FlowH('details', { className: 'rt-inspector-details', key: 'meta' },
        FlowH('summary', null, flowT(lang, 'inspector.meta', 'Raw meta')),
        FlowH('pre', { className: 'rt-inspector-pre' }, flowSafeJson(node.meta))
      )
    );
  }

  /* Absolutely positioned drawer: the host pane wrapper supplies position:relative. */
  return FlowH('div', {
    className: 'rt-inspector',
    'data-rt-inspector': 'node',
    role: 'dialog',
    'aria-modal': false,
    'aria-label': flowT(lang, 'inspector.title', 'Node inspector'),
    ref: drawerRef,
    onKeyDown: handleKeyDown
  },
    FlowH(FlowStyles, { key: 'styles' }),
    FlowH('div', { className: 'rt-inspector-head', key: 'head' }, head),
    body
  );
}

RT.flowModel = {
  layout: flowLayout,
  stackLayout: flowStackLayout,
  fitView: flowFitView,
  defaultView: flowDefaultView,
  viewAt: flowViewAt,
  severity: flowSeverity,
  statusColor: flowStatusColor,
  phaseTint: flowPhaseTint,
  wrapText: flowWrapText,
  edgeKinds: FLOW_EDGE_KINDS,
  constants: {
    maxNodes: FLOW_MAX_NODES,
    maxEdges: FLOW_MAX_EDGES,
    columnMax: FLOW_COL_MAX,
    nodeWidth: FLOW_NODE_W,
    nodeHeight: FLOW_NODE_H,
    gapX: FLOW_GAP_X,
    gapY: FLOW_GAP_Y,
    grid: FLOW_GRID,
    minZoom: FLOW_MIN_K,
    maxZoom: FLOW_MAX_K,
    defaultZoom: FLOW_DEFAULT_K,
    fitMinZoom: FLOW_FIT_MIN_K,
    narrowMaxWidth: FLOW_NARROW_MAX_W,
    narrowMinZoom: FLOW_NARROW_MIN_K,
    columnsMinWidth: FLOW_COLUMNS_MIN_W,
    stackCardMin: FLOW_STACK_CARD_MIN,
    stackMaxCols: FLOW_STACK_MAX_COLS
  }
};

RT.components = RT.components || {};
RT.components.FlowGraph = FlowGraph;
RT.components.NodeInspector = NodeInspector;

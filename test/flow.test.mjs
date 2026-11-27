import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const sourcePath = join(here, '..', 'src-client', '10-flow.js');
const raw = readFileSync(sourcePath, 'utf8');

/* Strip line and block comments while preserving string/template contents, so the
   "no module syntax" assertions cannot be fooled by commented-out code or by words
   inside literals. */
function stripComments(input) {
  let out = '';
  let index = 0;
  let mode = 'code';
  let quote = '';
  while (index < input.length) {
    const char = input[index];
    const next = input[index + 1];
    if (mode === 'code') {
      if (char === '/' && next === '*') {
        mode = 'block';
        index += 2;
        out += ' ';
        continue;
      }
      if (char === '/' && next === '/') {
        mode = 'line';
        index += 2;
        out += ' ';
        continue;
      }
      if (char === '"' || char === "'" || char === '`') {
        mode = 'string';
        quote = char;
        out += char;
        index += 1;
        continue;
      }
      out += char;
      index += 1;
      continue;
    }
    if (mode === 'block') {
      if (char === '*' && next === '/') {
        mode = 'code';
        index += 2;
        out += ' ';
        continue;
      }
      if (char === '\n') out += '\n';
      index += 1;
      continue;
    }
    if (mode === 'line') {
      if (char === '\n') {
        mode = 'code';
        out += '\n';
      }
      index += 1;
      continue;
    }
    // string mode
    out += char;
    if (char === '\\' && index + 1 < input.length) {
      out += input[index + 1];
      index += 2;
      continue;
    }
    if (char === quote) {
      mode = 'code';
      quote = '';
    }
    index += 1;
  }
  return out;
}

const code = stripComments(raw);

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function stubRT() {
  return { components: {} };
}

test('starts with the required section marker and has no module syntax', () => {
  assert.ok(raw.startsWith('/* Flow graph */'), 'file must start with the /* Flow graph */ marker');
  assert.ok(!/\bimport\b/.test(code), 'no import statements allowed');
  assert.ok(!/\bexport\b/.test(code), 'no export statements allowed');
  assert.ok(!/\brequire\s*\(/.test(code), 'no require() calls allowed');
  assert.ok(!/\bmodule\.exports\b/.test(code), 'no CommonJS module.exports');
});

test('registers both client components on RT.components', () => {
  assert.match(code, /RT\.components\.FlowGraph\s*=\s*FlowGraph\s*;/);
  assert.match(code, /RT\.components\.NodeInspector\s*=\s*NodeInspector\s*;/);
  assert.match(code, /RT\.components\s*=\s*RT\.components\s*\|\|\s*\{\s*\};/);
  assert.ok(
    raw.trimEnd().endsWith('RT.components.NodeInspector = NodeInspector;'),
    'file must end with the two RT.components assignments'
  );
});

test('edge kind list covers all five contract kinds', () => {
  const match = code.match(/var FLOW_EDGE_KINDS\s*=\s*\[([\s\S]*?)\];/);
  assert.ok(match, 'FLOW_EDGE_KINDS declaration not found');
  const kinds = match[1].match(/'([a-z_]+)'/g).map((item) => item.replace(/'/g, ''));
  assert.deepEqual(kinds.slice().sort(), ['derived_from', 'parent', 'proves', 'spawns', 'yields']);
  for (const kind of ['spawns', 'yields', 'derived_from', 'proves', 'parent']) {
    assert.ok(code.includes("'" + kind + "'"), `missing edge kind ${kind}`);
  }
});

test('source parses as a function body without React', () => {
  assert.doesNotThrow(() => new Function('RT', raw), 'component source must be valid function-body code');
  const fn = new Function('RT', raw);
  const stub = stubRT();
  assert.doesNotThrow(() => fn(stub), 'component source must execute with a minimal RT stub');
  assert.equal(typeof stub.components.FlowGraph, 'function');
  assert.equal(typeof stub.components.NodeInspector, 'function');
  assert.equal(typeof stub.flowModel.layout, 'function');
  assert.equal(typeof stub.flowModel.fitView, 'function');
  assert.equal(typeof stub.flowModel.defaultView, 'function');
});

test('does not use unsafe DOM APIs', () => {
  assert.ok(!/document\.body/.test(code), 'document.body is not allowed');
  assert.ok(!/\.innerHTML\b/.test(code), 'innerHTML is not allowed');
  assert.ok(!/dangerouslySetInnerHTML/.test(code), 'dangerouslySetInnerHTML is not allowed');
  assert.ok(!/\binsertAdjacentHTML\b/.test(code), 'insertAdjacentHTML is not allowed');
});

test('required translation keys are all requested through RT.t with fallbacks', () => {
  const directKeys = [
    'flow.title', 'flow.empty', 'flow.emptyHint', 'flow.fit', 'flow.zoomIn',
    'flow.zoomOut', 'flow.legend', 'flow.more', 'flow.filtered',
    'inspector.title', 'inspector.status', 'inspector.phase', 'inspector.confidence',
    'inspector.asset', 'inspector.created', 'inspector.toolRun', 'inspector.command',
    'inspector.exit', 'inspector.output', 'inspector.meta', 'inspector.close', 'inspector.empty'
  ];
  for (const key of directKeys) {
    const quoted = new RegExp("['\"]" + escapeRegExp(key) + "['\"]");
    assert.ok(quoted.test(code), `key ${key} is not used through flowT/RT.t`);
  }
  // Node and edge keys are composed from a prefix plus the domain vocabulary.
  assert.ok(code.includes("'flow.node.'"), 'node labels must be requested as flow.node.<type>');
  assert.ok(code.includes("'flow.edge.'"), 'edge labels must be requested as flow.edge.<kind>');
  for (const type of ['goal', 'intent', 'fact', 'finding', 'asset']) {
    assert.ok(code.includes("'" + type + "'"), `missing node type ${type}`);
  }
  assert.match(code, /function flowT\(/);
  assert.match(code, /typeof RT\.t === 'function'/);
  // 00-core returns the key itself for a missing entry; the fallback must still win.
  assert.match(code, /value === key/);
});

test('fixed 236px columns, 8px grid, readable zoom range and scroll-lane spacing are declared', () => {
  const readNumber = (name) => {
    const match = code.match(new RegExp('var ' + name + '\\s*=\\s*(\\d+(?:\\.\\d+)?)'));
    assert.ok(match, `${name} declaration not found`);
    return Number(match[1]);
  };
  assert.equal(readNumber('FLOW_NODE_W'), 236);
  assert.equal(readNumber('FLOW_NODE_H'), 92);
  assert.equal(readNumber('FLOW_GAP_X'), 52, 'column gap doubles as the label lane');
  assert.equal(readNumber('FLOW_GAP_Y'), 24);
  assert.equal(readNumber('FLOW_GRID'), 8);
  assert.equal(readNumber('FLOW_COL_MAX'), 8);
  assert.equal(readNumber('FLOW_MAX_NODES'), 120);
  assert.equal(readNumber('FLOW_MAX_EDGES'), 500);
  assert.equal(readNumber('FLOW_DEFAULT_K'), 0.8);
  assert.equal(readNumber('FLOW_FIT_MIN_K'), 0.25);
  assert.equal(readNumber('FLOW_MIN_K'), 0.25);
  assert.equal(readNumber('FLOW_MAX_K'), 2);
  assert.equal(readNumber('FLOW_READABLE_K'), 0.7);
  assert.equal(readNumber('FLOW_START_PAD'), 14);
  // Node cards and columns are no longer width-adaptive.
  assert.ok(!/116 \+ maxChars/.test(code), 'column width must stay fixed');
});

test('render pipeline covers accessibility, zoom/pan, fit, legend and dense graphs', () => {
  assert.match(code, /useMemo\(/);
  assert.match(code, /nodesSig/);
  assert.match(code, /flowT\(lang, 'flow\.more'/);
  assert.match(code, /requestAnimationFrame/);
  assert.match(code, /cancelAnimationFrame/);
  assert.match(code, /addEventListener\('wheel'/);
  assert.match(code, /setPointerCapture/);
  assert.match(code, /flowFitView/);
  assert.match(code, /viewBox/);
  assert.match(code, /RT\.typeVar/);
  assert.match(code, /flow\.legend/);
  assert.match(code, /rt-flow-empty/);
  assert.match(code, /rt-flow-legend/);
  assert.match(code, /role:\s*'group'/);
  assert.match(code, /role:\s*'button'/);
  assert.match(code, /role:\s*'application'/);
  assert.match(code, /tabIndex:\s*0/);
  assert.match(code, /'aria-label'/);
  assert.match(code, /'aria-keyshortcuts'/);
  assert.match(code, /ArrowRight/);
  assert.match(code, /ArrowLeft/);
  assert.match(code, /prefers-reduced-motion/);
  assert.match(code, /:focus-visible/);
  assert.match(code, /'data-rt-inspector'/);
  assert.match(code, /position:absolute/);
  assert.match(code, /querySelectorAll/);
  assert.match(code, /document\.activeElement/);
  assert.ok(!/\bsetInterval\s*\(/.test(code), 'setInterval must not be used');
  assert.ok(!/\bsetTimeout\s*\(/.test(code), 'setTimeout must not be used');
});

test('CVSS severity bands are ordered and textual (no colour-only meaning)', () => {
  for (const band of ['critical', 'high', 'medium', 'low', 'none']) {
    assert.ok(code.includes("id: '" + band + "'"), `severity band ${band} missing`);
  }
  assert.match(code, /severity\.text/);
  assert.match(code, /CVSS /);
});

test('styling uses short transitions, no decorative loops and world-space grid dots', () => {
  assert.ok(!/animation\s*:\s*(?!none)/.test(code), 'no CSS animations are allowed');
  assert.ok(!/infinite/.test(code), 'no infinite animations are allowed');
  assert.ok(!/@keyframes/.test(code), 'no keyframes are allowed');
  assert.ok(!/setInterval|requestAnimationFrame\(function loop/.test(code));
  const durations = [...code.matchAll(/transition[^;']*?(\d*\.?\d+)(ms|s)/g)].map((match) => ({ value: Number(match[1]), unit: match[2] }));
  assert.ok(durations.length >= 3, 'interactive states need transitions');
  for (const { value, unit } of durations) {
    const ms = unit === 'ms' ? value : value * 1000;
    assert.ok(ms >= 80 && ms <= 200, `transition ${ms}ms must stay between 80 and 200ms`);
  }
  assert.match(code, /patternUnits:\s*'userSpaceOnUse'/);
  assert.match(code, /className:\s*'rt-flow-colchips'/);
  assert.match(code, /rt-flow-col-band/);
  assert.match(code, /rt-flow-node-linked/);
  assert.match(code, /rt-flow-edge-label/);
  assert.match(code, /rt-flow-hint/);
});

/* DOM-free render check: a tiny React-compatible hook surface (state, refs, memo and a
   no-op effect collector) is enough to execute both components, because they never touch
   the DOM during render. This catches runtime errors that a pure parse test would miss. */
function makeStubRT() {
  let hookIndex = 0;
  let states = [];
  let refs = [];
  const React = {
    useState(initial) {
      const index = hookIndex++;
      if (!(index in states)) states[index] = typeof initial === 'function' ? initial() : initial;
      const set = (value) => {
        states[index] = typeof value === 'function' ? value(states[index]) : value;
      };
      return [states[index], set];
    },
    useRef(initial) {
      const index = hookIndex++;
      if (!(index in refs)) refs[index] = { current: initial };
      return refs[index];
    },
    useMemo(factory) { return factory(); },
    useEffect() { return undefined; },
    useCallback(fn) { return fn; }
  };
  const h = (type, props, ...children) => {
    if (typeof type === 'function') return type(Object.assign({}, props, { children }));
    return {
      type,
      props: props || {},
      children: children.flat(Infinity).filter((child) => child !== null && child !== undefined && child !== false)
    };
  };
  const RT = { React, h, t: () => null, fmt: {}, components: {}, icons: {}, theme: {} };
  new Function('RT', raw)(RT);
  return {
    RT,
    render(Component, props) {
      hookIndex = 0;
      states = [];
      refs = [];
      return Component(props);
    }
  };
}

function walkTree(node, visit) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    node.forEach((child) => walkTree(child, visit));
    return;
  }
  visit(node);
  (node.children || []).forEach((child) => walkTree(child, visit));
}

function collectTree(node, predicate) {
  const found = [];
  walkTree(node, (current) => {
    if (predicate(current)) found.push(current);
  });
  return found;
}

function treeText(node) {
  const parts = [];
  walkTree(node, (current) => {
    (current.children || []).forEach((child) => {
      if (typeof child === 'string' || typeof child === 'number') parts.push(String(child));
    });
  });
  return parts.join(' | ');
}

function sampleNode(index, type, extra) {
  return Object.assign({
    id: 'n' + index,
    type,
    title: 'Node ' + index + ' sample title',
    phase: 'recon',
    status: 'open',
    confidence: 0.7,
    asset: 'example.com',
    createdAt: '2026-01-01T00:00:' + String(index % 60).padStart(2, '0') + 'Z',
    meta: { index }
  }, extra || {});
}

function sampleGraph(count) {
  const types = ['goal', 'intent', 'fact', 'finding', 'asset'];
  const nodes = [];
  const edges = [];
  for (let i = 0; i < count; i++) {
    nodes.push(sampleNode(i, types[i % 5], { cvss: i === 3 ? 9.8 : null, severity: i === 3 ? 'critical' : null }));
    if (i > 0) edges.push({ id: 'e' + i, from: nodes[i - 1].id, to: nodes[i].id, kind: ['spawns', 'yields', 'derived_from', 'proves', 'parent'][i % 5] });
  }
  return { nodes, edges };
}

function overlaps(nodes) {
  const pairs = [];
  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) {
      const a = nodes[i];
      const b = nodes[j];
      if (a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h) {
        pairs.push([a.node.id, b.node.id]);
      }
    }
  }
  return pairs;
}

test('pure layout is deterministic, non-overlapping, gridded and inside its bounds', () => {
  const stub = makeStubRT();
  const model = stub.RT.flowModel;
  const graph = sampleGraph(10);
  graph.edges.push({ id: 'back', from: 'n8', to: 'n1', kind: 'derived_from' });
  graph.edges.push({ id: 'self', from: 'n2', to: 'n2', kind: 'proves' });
  graph.edges.push({ id: 'missing', from: 'n2', to: 'nope', kind: 'proves' });

  const first = model.layout(graph.nodes, graph.edges, false, { maxPerColumn: 8 });
  const second = model.layout(graph.nodes, graph.edges, false, { maxPerColumn: 8 });
  assert.deepEqual(
    first.nodes.map((item) => [item.node.id, item.x, item.y, item.w, item.h]),
    second.nodes.map((item) => [item.node.id, item.x, item.y, item.w, item.h])
  );
  assert.deepEqual(first.edges.map((edge) => edge.d), second.edges.map((edge) => edge.d));
  assert.equal(first.nodeW, 236);
  assert.equal(first.nodeH, 92);
  assert.equal(first.columns.length, 5);
  assert.ok(first.bounds.width > 0 && first.bounds.height > 0);
  assert.equal(first.railY % 8, 0);
  assert.equal(overlaps(first.nodes).length, 0, 'cards must never overlap');
  for (const item of first.nodes) {
    assert.equal(item.x % 8, 0, 'x must snap to the 8px grid');
    assert.equal(item.y % 8, 0, 'y must snap to the 8px grid');
    assert.ok(item.x >= 0 && item.y >= 0);
    assert.ok(item.x + item.w <= first.bounds.width, `${item.node.id} overflows width`);
    assert.ok(item.y + item.h <= first.bounds.height, `${item.node.id} overflows height`);
  }
  for (let index = 1; index < first.columns.length; index++) {
    assert.equal(first.columns[index].x - first.columns[index - 1].x, 288, 'one consistent 236+52 column step');
    assert.equal(first.columns[index].w, first.columns[index - 1].w);
  }
  for (const column of first.columns) {
    assert.equal(column.count, column.total);
    assert.equal(column.hidden, 0);
    assert.match(column.tint, /var\(--/);
  }
  for (const edge of first.edges) {
    assert.match(edge.d, /^M /);
    assert.ok(!edge.d.includes(' C '), 'edges must be orthogonal');
    assert.ok(edge.d.includes(' L ') || edge.d.includes(' Q '));
  }
  const selfEdge = first.edges.find((edge) => edge.id === 'self');
  assert.equal(selfEdge, undefined, 'self edges are skipped');
  assert.equal(first.edges.some((edge) => edge.to === 'nope'), false, 'missing endpoints are skipped');
  const back = first.edges.find((edge) => edge.id === 'back');
  assert.ok(back, 'back edge must be kept');
  const lowest = Math.max(...first.nodes.map((item) => item.y + item.h));
  assert.ok(back.my >= lowest, 'back edges use the bottom rail below the cards');
});

test('layout caps, column collapse and empty layout stay bounded and deterministic', () => {
  const stub = makeStubRT();
  const model = stub.RT.flowModel;
  const dense = sampleGraph(200);
  const types = ['goal', 'intent', 'fact', 'finding', 'asset'];
  dense.nodes.forEach((node, index) => {
    node.createdAt = new Date(Date.UTC(2026, 0, 1, 0, 0, index)).toISOString();
    node.type = types[index % 5];
  });
  const manyEdges = [];
  for (let index = 0; index < 650; index++) {
    manyEdges.push({ id: 'x' + index, from: 'n' + (index % 200), to: 'n' + ((index + 1) % 200), kind: 'yields' });
  }
  const capped = model.layout(dense.nodes, manyEdges, false, { maxPerColumn: 0 });
  assert.ok(capped.nodes.length <= model.constants.maxNodes);
  assert.ok(capped.edges.length <= model.constants.maxEdges);
  assert.ok(capped.hiddenNodes >= 80, 'the global node cap is reported');
  assert.equal(capped.nodes.some((item) => item.node.id === 'n199'), true, 'newest nodes survive the cap');

  const collapsed = model.layout(dense.nodes, manyEdges, false, { maxPerColumn: 8 });
  assert.ok(collapsed.nodes.length <= 40, 'eight per column when collapsed');
  assert.equal(collapsed.hiddenColumns, 80);
  for (const column of collapsed.columns) {
    assert.equal(column.count, 8);
    assert.equal(column.hidden, 16);
  }
  assert.ok(collapsed.nodes.every((item) => item.y + item.h <= collapsed.bounds.height));

  const empty = model.layout([], [], false, {});
  assert.equal(empty.nodes.length, 0);
  assert.equal(empty.columns.length, 5);
  assert.ok(empty.bounds.width > 0 && empty.bounds.height > 0);
  assert.equal(empty.bounds.width % 8, 0);
});

test('fit reaches every column while the default stays readable and starts at column one', () => {
  const stub = makeStubRT();
  const model = stub.RT.flowModel;
  const bounds = { minX: 0, minY: 0, width: 1440, height: 500 };
  const fit = model.fitView({ w: 420, h: 620 }, bounds);
  assert.ok(fit.k > 0.25 && fit.k < 0.4, 'Fit reaches overview scale so all five columns are reachable');
  assert.ok(model.fitView({ w: 2400, h: 1400 }, bounds).k <= 2, 'fit clamps at the 2.0 ceiling');
  const fallback = model.fitView({ w: 400, h: 300 }, { minX: 0, minY: 0, width: 40000, height: 40000 });
  assert.ok(fallback.k >= 0.25);
  const def = model.defaultView({ w: 820, h: 520 }, bounds);
  assert.equal(def.k, 0.7, 'default never drops below the readable 0.7 scale');
  assert.equal(def.x, 14, 'default anchors at the first column instead of clipping both edges');
  const centered = model.defaultView({ w: 2400, h: 1400 }, { minX: 0, minY: 0, width: 600, height: 300 });
  assert.equal(centered.k, 0.8, 'small graphs settle at the 0.8 default');
  assert.equal(model.viewAt({ w: 800, h: 400 }, bounds, 1.25).k, 1.25);
  const readableFit = model.fitView({ w: 2400, h: 1400 }, bounds);
  assert.ok(readableFit.k <= 1.25, 'fit never zooms past the natural scale');
});

test('420px default camera keeps the first two columns fully inside the pane', () => {
  const stub = makeStubRT();
  const model = stub.RT.flowModel;
  const graph = sampleGraph(12);
  const layout = model.layout(graph.nodes, graph.edges, false, { maxPerColumn: 8 });
  const firstTwo = layout.columns.slice(0, 2);
  assert.equal(firstTwo.length, 2, 'goal and intent columns must exist');

  const narrow = model.defaultView({ w: 420, h: 700 }, layout.bounds);
  assert.ok(narrow.k >= model.constants.narrowMinZoom, 'narrow default stays above the readability floor');
  assert.ok(narrow.k < 0.7, 'narrow default trades some readability for a complete first column pair');
  assert.equal(narrow.x, 14, 'narrow default is anchored, not centred');

  for (const width of [420, 400, 360]) {
    const view = model.defaultView({ w: width, h: 700 }, layout.bounds);
    for (const column of firstTwo) {
      const left = column.x * view.k + view.x;
      const right = (column.x + column.w) * view.k + view.x;
      assert.ok(left >= 0, `${column.type} column must not start off the left edge at ${width}px`);
      assert.ok(right <= width - 20 + 0.001, `${column.type} column must be fully visible at ${width}px (right ${right})`);
    }
  }

  const wide = model.defaultView({ w: 820, h: 520 }, layout.bounds);
  assert.equal(wide.k, 0.7, 'the readable default is unchanged above the narrow breakpoint');
  assert.equal(wide.x, 14);
  assert.ok(
    !/offscreenColumns > 0 && view\.k >= FLOW_READABLE_K/.test(code),
    'the more-columns affordance must survive a below-readable narrow default zoom'
  );
  assert.match(code, /offscreenColumns > 0 \? FlowH\('button'/, 'off-screen columns keep their fit affordance');
});

test('renders empty, populated, filtered, sparse and dense graphs with a React stub', () => {
  const stub = makeStubRT();
  const types = ['goal', 'intent', 'fact', 'finding', 'asset'];

  const emptyTree = stub.render(stub.RT.components.FlowGraph, {
    snapshot: { nodes: [], edges: [], phases: [] },
    lang: 'en',
    onSelect() {}
  });
  assert.ok(treeText(emptyTree).includes('No graph yet'));
  assert.ok(treeText(emptyTree).includes('Start by capturing a goal'));
  assert.equal(collectTree(emptyTree, (node) => node.props && node.props.role === 'button' && node.props['data-flow-node']).length, 0);

  const nodes = [];
  const edges = [];
  for (let i = 0; i < 10; i++) {
    nodes.push(sampleNode(i, types[i % 5], { cvss: i === 3 ? 9.8 : null, severity: i === 3 ? 'critical' : null }));
    if (i > 0) edges.push({ id: 'e' + i, from: nodes[i - 1].id, to: nodes[i].id, kind: ['spawns', 'yields', 'derived_from', 'proves', 'parent'][i % 5] });
  }
  const snapshot = { nodes, edges, phases: [{ id: 'recon', name: 'Reconnaissance' }], findings: [], toolRuns: [] };
  const tree = stub.render(stub.RT.components.FlowGraph, {
    snapshot,
    lang: 'en',
    selectedId: 'n3',
    phaseFilter: 'recon',
    onSelect() {}
  });
  const renderedNodes = collectTree(tree, (node) => node.props && node.props.role === 'button' && node.props['data-flow-node']);
  assert.equal(renderedNodes.length, 10);
  assert.ok(renderedNodes.every((node) => node.props['data-flow-type'] && 'data-flow-status' in node.props));
  assert.equal(collectTree(tree, (node) => node.props && node.props.className === 'rt-flow-selected-ring').length, 1);
  assert.equal(collectTree(tree, (node) => node.props && node.props.className === 'rt-flow-edge').length, edges.length);
  assert.ok(treeText(tree).includes('Filtered: Reconnaissance'));
  assert.ok(treeText(tree).includes('more column'), 'off-screen columns expose a fit affordance');

  // Sticky screen-space column chips and SVG headers both carry counts.
  const chips = collectTree(tree, (node) => node.props && node.props.className === 'rt-flow-colchip');
  assert.equal(chips.length, 5);
  assert.ok(treeText({ children: chips }).includes('Goal'));
  const heads = collectTree(tree, (node) => node.props && node.props['data-flow-column']);
  assert.equal(heads.length, 5);
  assert.ok(heads.every((head) => /: \d+/.test(head.props['aria-label'])));
  assert.ok(collectTree(tree, (node) => node.props && node.props.className === 'rt-flow-col-band').length >= 5);
  assert.ok(collectTree(tree, (node) => node.type === 'pattern' && node.props.patternUnits === 'userSpaceOnUse').length === 1);

  // A different phase dims every node outside the filter.
  const dimmed = stub.render(stub.RT.components.FlowGraph, {
    snapshot,
    lang: 'en',
    phaseFilter: 'enumeration',
    onSelect() {}
  });
  const dimmedNodes = collectTree(dimmed, (node) => node.props && node.props['data-flow-node']);
  assert.ok(dimmedNodes.every((node) => node.props.style && node.props.style.opacity < 1));

  // Malformed entries are skipped instead of throwing.
  const sparse = stub.render(stub.RT.components.FlowGraph, {
    snapshot: {
      nodes: [null, sampleNode(90, 'unknown-type'), { id: 'plain', type: 'goal' }],
      edges: [null, { id: 'bad', from: 'plain', to: 'missing', kind: 'nope' }],
      phases: []
    },
    lang: 'en',
    onSelect() {}
  });
  assert.equal(collectTree(sparse, (node) => node.props && node.props['data-flow-node']).length, 2);

  // Dense graph: 120 newest nodes survive the global cap, eight per column are
  // rendered collapsed and the rest is reported.
  const denseNodes = [];
  for (let i = 0; i < 150; i++) {
    denseNodes.push(sampleNode(i, types[i % 5], { createdAt: new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString() }));
  }
  const dense = stub.render(stub.RT.components.FlowGraph, {
    snapshot: { nodes: denseNodes, edges: [], phases: [] },
    lang: 'en',
    onSelect() {}
  });
  assert.equal(collectTree(dense, (node) => node.props && node.props['data-flow-node']).length, 40);
  assert.ok(treeText(dense).includes('+30 more'));
  assert.ok(treeText(dense).includes('Node 149 sample title'));
  assert.ok(!treeText(dense).includes('Node 0 sample title'));
  assert.ok(collectTree(dense, (node) => node.props && node.props.className === 'rt-flow-btn' && node.props['aria-pressed'] !== undefined).length >= 1);

  // Inspector renders linked tool run, chips, meta details and the empty state.
  nodes[3].toolRunId = 'tr1';
  snapshot.toolRuns.push({
    id: 'tr1', tool: 'nmap', command: 'nmap -sV example.com', exitCode: 0,
    status: 'ok', durationMs: 1200, stdout: 'PORT 443/tcp open'
  });
  const inspector = stub.render(stub.RT.components.NodeInspector, {
    node: nodes[3], snapshot, lang: 'en', onClose() {}
  });
  const inspectorText = treeText(inspector);
  assert.ok(inspectorText.includes('Node 3 sample title'));
  assert.ok(inspectorText.includes('nmap -sV example.com'));
  assert.ok(inspectorText.includes('PORT 443/tcp open'));
  assert.equal(collectTree(inspector, (node) => node.type === 'details').length, 1);
  assert.deepEqual(
    collectTree(inspector, (node) => node.props && node.props.className === 'rt-inspector-chip').map((node) => node.children.join('')),
    ['9.8 critical', 'CVSS 9.8']
  );
  const emptyInspector = stub.render(stub.RT.components.NodeInspector, {
    node: null, snapshot, lang: 'en', onClose() {}
  });
  assert.ok(treeText(emptyInspector).includes('Select a node'));
});

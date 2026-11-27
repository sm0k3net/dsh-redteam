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

test('laid-out columns, spacing and node width stay inside the required bounds', () => {
  const readNumber = (name) => {
    const match = code.match(new RegExp('var ' + name + '\\s*=\\s*(\\d+(?:\\.\\d+)?)'));
    assert.ok(match, `${name} declaration not found`);
    return Number(match[1]);
  };
  const gapX = readNumber('FLOW_GAP_X');
  const gapY = readNumber('FLOW_GAP_Y');
  const denseGap = readNumber('FLOW_DENSE_GAP');
  assert.ok(gapX >= 24 && gapX <= 32, 'column spacing must be 24-32px');
  assert.ok(gapY >= 24 && gapY <= 32, 'row spacing must be 24-32px');
  assert.ok(denseGap >= 24 && denseGap <= 32, 'dense spacing must stay in 24-32px');
  assert.equal(readNumber('FLOW_MIN_W'), 210);
  assert.equal(readNumber('FLOW_MAX_W'), 240);
  assert.equal(readNumber('FLOW_MAX_NODES'), 120);
  assert.equal(readNumber('FLOW_LABEL_ZOOM'), 0.8);
  assert.match(code, /Math\.round\(flowClamp\(116 \+ maxChars \* 6\.1, FLOW_MIN_W, FLOW_MAX_W\)\)/);
  assert.match(code, /Math\.min\(\(width - 24\) \/ boxW, \(height - 24\) \/ boxH, 1\.25\)/);
});

test('render pipeline covers accessibility, zoom/pan, fit, legend and dense graphs', () => {
  // Layout uses a memoised signature and a hard render cap with a "+N more" note.
  assert.match(code, /useMemo\(/);
  assert.match(code, /nodesSig/);
  assert.match(code, /flowT\(lang, 'flow\.more'/);
  // Viewport interaction.
  assert.match(code, /requestAnimationFrame/);
  assert.match(code, /cancelAnimationFrame/);
  assert.match(code, /addEventListener\('wheel'/);
  assert.match(code, /setPointerCapture/);
  assert.match(code, /flowFitView/);
  assert.match(code, /viewBox/);
  assert.match(code, /RT\.typeVar/);
  // Legend + empty state + dense handling.
  assert.match(code, /flow\.legend/);
  assert.match(code, /rt-flow-empty/);
  assert.match(code, /rt-flow-legend/);
  // Accessibility.
  assert.match(code, /role:\s*'group'/);
  assert.match(code, /role:\s*'button'/);
  assert.match(code, /tabIndex:\s*0/);
  assert.match(code, /'aria-label'/);
  assert.match(code, /ArrowRight/);
  assert.match(code, /ArrowLeft/);
  assert.match(code, /prefers-reduced-motion/);
  assert.match(code, /:focus-visible/);
  // Inspector is an inline absolute drawer with a focus trap.
  assert.match(code, /'data-rt-inspector'/);
  assert.match(code, /position:absolute/);
  assert.match(code, /querySelectorAll/);
  assert.match(code, /document\.activeElement/);
  // No timers that could leak between snapshots.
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
  assert.equal(collectTree(tree, (node) => node.props && node.props.className === 'rt-flow-selected-ring').length, 1);
  assert.equal(collectTree(tree, (node) => node.props && node.props.className === 'rt-flow-edge').length, edges.length);
  assert.ok(treeText(tree).includes('Filtered: Reconnaissance'));
  assert.ok(collectTree(tree, (node) => node.type === 'text' && String((node.children || []).join('')).includes(' · ')).length >= 5);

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

  // Dense graph: 120 newest nodes render, the rest is reported in the "+N more" note.
  const denseNodes = [];
  for (let i = 0; i < 150; i++) {
    denseNodes.push(sampleNode(i, types[i % 5], { createdAt: new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString() }));
  }
  const dense = stub.render(stub.RT.components.FlowGraph, {
    snapshot: { nodes: denseNodes, edges: [], phases: [] },
    lang: 'en',
    onSelect() {}
  });
  assert.equal(collectTree(dense, (node) => node.props && node.props['data-flow-node']).length, 120);
  assert.ok(treeText(dense).includes('+30 more'));
  assert.ok(treeText(dense).includes('Node 149 sample title'));
  assert.ok(!treeText(dense).includes('Node 0 sample title'));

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

import test from 'node:test';
import assert from 'node:assert/strict';

import { createMethodology } from '../lib/host/methodology.js';
import { doctrine, presetPrefix } from '../lib/host/prompts.js';

const DOMAIN_PHASES = [
  'pre-engagement',
  'recon',
  'enumeration',
  'vulnerability-analysis',
  'exploitation',
  'privilege-escalation',
  'lateral-movement',
  'post-exploitation',
  'reporting',
];

const methodology = createMethodology();

const WSTG_CATEGORIES = [
  'INFO', 'CONF', 'IDNT', 'ATHN', 'ATHZ', 'SESS',
  'INPV', 'ERRH', 'CRYP', 'BUSL', 'CLNT', 'APIT',
];

test('all() reports the shipped knowledge base sizes', async () => {
  const { counts, versions } = await methodology.all();
  assert.equal(counts.wstg, 97);
  assert.ok(counts.wstg >= 60, 'at least 60 WSTG tests');
  assert.equal(counts.wstgCategories, WSTG_CATEGORIES.length);
  assert.equal(counts.phases, DOMAIN_PHASES.length);
  assert.equal(counts.ptesPhases, 7);
  assert.equal(counts.nistPhases, 4);
  assert.equal(counts.owasp, 40);
  assert.deepEqual(counts.owaspFamilies, { web: 10, api: 10, llm: 10, mobile: 10 });
  assert.ok(counts.cwe >= 40, 'at least 40 CWEs');
  assert.ok(counts.attack >= 25, 'at least 25 ATT&CK techniques');
  assert.equal(counts.cvssBands, 5);
  assert.equal(versions.wstg, '4.2');
});

test('WSTG v4.2 entries are unique, well formed, and cover every category', async () => {
  const tests = await methodology.wstg();
  assert.ok(Array.isArray(tests));
  assert.ok(tests.length >= 60);

  const ids = new Set();
  for (const entry of tests) {
    assert.match(entry.id, /^WSTG-[A-Z]{4}-\d{2}$/, `bad id ${entry.id}`);
    assert.ok(!ids.has(entry.id), `duplicate id ${entry.id}`);
    ids.add(entry.id);
    assert.equal(entry.id.split('-')[1], entry.category);
    assert.equal(typeof entry.title, 'string');
    assert.ok(entry.title.length > 5, `title missing for ${entry.id}`);
    assert.equal(typeof entry.objective, 'string');
    assert.ok(entry.objective.length > 5, `objective missing for ${entry.id}`);
    assert.ok(Array.isArray(entry.tools) && entry.tools.length > 0, `tools missing for ${entry.id}`);
    assert.ok(Array.isArray(entry.assetTypes) && entry.assetTypes.length > 0, `assetTypes missing for ${entry.id}`);
    assert.ok(entry.assetTypes.every((a) => ['web', 'api', 'mobile', 'infra'].includes(a)));
    assert.ok(Array.isArray(entry.owasp) && entry.owasp.length > 0, `owasp mapping missing for ${entry.id}`);
    assert.ok(entry.owasp.every((a) => /^A(0[1-9]|10)$/.test(a)));
    assert.ok(!/undefined/.test(`${entry.title} ${entry.objective}`));
  }

  for (const category of WSTG_CATEGORIES) {
    assert.ok(
      tests.some((entry) => entry.category === category),
      `no tests for category ${category}`,
    );
  }

  // Spot-check exact v4.2 titles.
  const byId = new Map(tests.map((entry) => [entry.id, entry]));
  assert.equal(byId.get('WSTG-INFO-01').title, 'Conduct Search Engine Discovery Reconnaissance for Information Leakage');
  assert.equal(byId.get('WSTG-CONF-11').title, 'Test Cloud Storage');
  assert.equal(byId.get('WSTG-ATHN-01').title, 'Testing for Credentials Transported over an Encrypted Channel');
  assert.equal(byId.get('WSTG-ATHZ-04').title, 'Testing for Insecure Direct Object References');
  assert.equal(byId.get('WSTG-INPV-19').title, 'Testing for Server-Side Request Forgery');
  assert.equal(byId.get('WSTG-CLNT-13').title, 'Testing for Cross Site Script Inclusion');
  assert.equal(byId.get('WSTG-APIT-01').title, 'Testing GraphQL');

  // Only a small number of legacy tests are flagged deprecated.
  const deprecated = tests.filter((entry) => entry.deprecated);
  assert.ok(deprecated.length >= 1 && deprecated.length <= 3);
  assert.ok(deprecated.every((entry) => typeof entry.deprecatedReason === 'string' && entry.deprecatedReason.length > 10));
});

test('WSTG filters by query, asset type, and technology', async () => {
  const sql = await methodology.wstg('sql');
  assert.deepEqual(sql.map((entry) => entry.id), ['WSTG-INPV-05']);

  const authn = await methodology.wstg('authentication');
  assert.ok(authn.length > 0);
  assert.ok(authn.some((entry) => entry.category === 'ATHN'));

  const apiOnly = await methodology.wstg(undefined, { assetType: 'api' });
  assert.ok(apiOnly.length > 0);
  assert.ok(apiOnly.every((entry) => entry.assetTypes.includes('api')));

  const graphql = await methodology.wstg(undefined, { technology: 'graphql' });
  assert.ok(graphql.some((entry) => entry.id === 'WSTG-APIT-01'));
  assert.ok(graphql.every((entry) => entry.technologies.includes('graphql')));

  const objectArg = await methodology.wstg({ assetType: 'mobile' });
  assert.ok(objectArg.length > 0);
  assert.ok(objectArg.every((entry) => entry.assetTypes.includes('mobile')));
});

test('OWASP families expose exact 2021/2023/2025/2024 items', async () => {
  const web = await methodology.owasp('web');
  assert.equal(web.family, 'web');
  assert.equal(web.year, 2021);
  assert.deepEqual(web.items.map((item) => item.id), [
    'A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07', 'A08', 'A09', 'A10',
  ]);
  assert.equal(web.items[0].title, 'Broken Access Control');
  assert.equal(web.items[9].title, 'Server-Side Request Forgery (SSRF)');

  const api = await methodology.owasp('api');
  assert.equal(api.year, 2023);
  assert.deepEqual(api.items.map((item) => item.id), [
    'API1', 'API2', 'API3', 'API4', 'API5', 'API6', 'API7', 'API8', 'API9', 'API10',
  ]);
  assert.equal(api.items[0].title, 'Broken Object Level Authorization');
  assert.equal(api.items[9].title, 'Unsafe Consumption of APIs');

  const llm = await methodology.owasp('llm');
  assert.equal(llm.year, 2025);
  assert.deepEqual(llm.items.map((item) => item.id), [
    'LLM01', 'LLM02', 'LLM03', 'LLM04', 'LLM05', 'LLM06', 'LLM07', 'LLM08', 'LLM09', 'LLM10',
  ]);
  assert.equal(llm.items[0].title, 'Prompt Injection');
  assert.equal(llm.items[9].title, 'Unbounded Consumption');

  const mobile = await methodology.owasp('mobile');
  assert.equal(mobile.year, 2024);
  assert.deepEqual(mobile.items.map((item) => item.id), [
    'M1', 'M2', 'M3', 'M4', 'M5', 'M6', 'M7', 'M8', 'M9', 'M10',
  ]);
  assert.equal(mobile.items[0].title, 'Improper Credential Usage');
  assert.equal(mobile.items[8].title, 'Insecure Data Storage');

  const one = await methodology.owasp('web', 'A01:2021');
  assert.equal(one.id, 'A01');
  assert.equal(one.family, 'web');
  await assert.rejects(() => methodology.owasp('unknown'));
});

test('CWE and ATT&CK lookups normalize ids and return lists', async () => {
  const allCwe = await methodology.cwe();
  assert.ok(allCwe.length >= 40);
  assert.equal(new Set(allCwe.map((entry) => entry.id)).size, allCwe.length);
  for (const entry of allCwe) {
    assert.match(entry.id, /^CWE-\d+$/);
    assert.ok(entry.name.length > 3);
    assert.ok(entry.description.length > 10);
    assert.ok(Array.isArray(entry.owasp) && entry.owasp.length > 0);
  }
  const xss = await methodology.cwe('79');
  assert.equal(xss.id, 'CWE-79');
  assert.match(xss.name, /Cross-site Scripting/);
  const unsafe = await methodology.cwe('CWE-89');
  assert.match(unsafe.name, /SQL Injection/);
  assert.equal(await methodology.cwe('CWE-999999'), undefined);

  const techniques = await methodology.attack();
  assert.ok(techniques.length >= 25);
  assert.equal(new Set(techniques.map((entry) => entry.id)).size, techniques.length);
  const tactics = new Set();
  for (const entry of techniques) {
    assert.match(entry.id, /^T\d{4}$/);
    assert.ok(entry.name.length > 3);
    assert.ok(entry.tactic.length > 3);
    tactics.add(entry.tactic);
  }
  assert.ok(tactics.size >= 10, 'ATT&CK coverage spans many tactics');
  const t1190 = await methodology.attack('1190');
  assert.equal(t1190.id, 'T1190');
  assert.equal(t1190.tactic, 'Initial Access');
  assert.equal(t1190.name, 'Exploit Public-Facing Application');
});

test('PTES and NIST phases map onto the nine domain phases', async () => {
  const phases = methodology.phases;
  assert.equal(phases.length, DOMAIN_PHASES.length);
  assert.deepEqual(phases.map((phase) => phase.id), DOMAIN_PHASES);
  assert.deepEqual(phases.map((phase) => phase.order), [1, 2, 3, 4, 5, 6, 7, 8, 9]);

  for (const phase of phases) {
    assert.ok(phase.name.length > 2);
    assert.ok(phase.objective.length > 10);
    assert.ok(Array.isArray(phase.activities) && phase.activities.length > 0);
    assert.ok(Array.isArray(phase.deliverables) && phase.deliverables.length > 0);
    assert.ok(phase.gate.length > 10);
    assert.ok(Array.isArray(phase.ptesPhases) && phase.ptesPhases.length > 0);
  }

  const covered = new Set(phases.flatMap((phase) => phase.ptesPhases));
  assert.deepEqual([...covered].sort((a, b) => a - b), [1, 2, 3, 4, 5, 6, 7]);

  const pre = phases[0];
  assert.match(pre.gate, /roe\.accepted/);
  assert.match(pre.gate, /scope/);

  const nist = await methodology.nist();
  assert.equal(nist.phases.length, 4);
  assert.deepEqual(nist.phases.map((phase) => phase.name), ['Planning', 'Discovery', 'Attack', 'Reporting']);
  for (const phase of nist.phases) {
    assert.ok(phase.objective.length > 10);
    assert.ok(phase.activities.length > 0);
    assert.ok(phase.deliverables.length > 0);
    assert.ok(phase.gate.length > 10);
    assert.ok(phase.mappedDomainPhases.every((id) => DOMAIN_PHASES.includes(id)));
  }

  const cvss = await methodology.cvss();
  assert.equal(cvss.version, '3.1');
  assert.deepEqual(cvss.bands.map((band) => band.label), ['None', 'Low', 'Medium', 'High', 'Critical']);
  assert.deepEqual(cvss.bands.map((band) => band.max), [0, 3.9, 6.9, 8.9, 10]);
});

test('recommend() filters by asset type and technology clues, capped at 20', async () => {
  const defaults = await methodology.recommend();
  assert.equal(defaults.length, 20);

  const api = await methodology.recommend({ assetTypes: ['api'] });
  assert.equal(api.length, 20);
  const allTests = await methodology.wstg();
  const byId = new Map(allTests.map((entry) => [entry.id, entry]));
  for (const pick of api) {
    assert.ok(byId.get(pick.wstgId).assetTypes.includes('api'), `${pick.wstgId} is not an API test`);
    assert.ok(pick.title.length > 5);
    assert.ok(Array.isArray(pick.tools) && pick.tools.length > 0);
  }

  const graphql = await methodology.recommend({ technologies: ['graphql'] });
  assert.ok(graphql.length > 0 && graphql.length <= 20);
  assert.ok(graphql.some((pick) => pick.wstgId === 'WSTG-APIT-01'));
  for (const pick of graphql) {
    assert.ok((byId.get(pick.wstgId).technologies || []).includes('graphql'));
  }

  const wordpress = await methodology.recommend({ technologies: ['WordPress'] });
  assert.ok(wordpress.some((pick) => pick.wstgId === 'WSTG-INPV-05'));

  const llm = await methodology.recommend({ technologies: ['llm'] });
  assert.ok(llm.some((pick) => pick.wstgId === 'WSTG-INPV-19'));

  const mobile = await methodology.recommend({ assetTypes: ['mobile'] });
  assert.ok(mobile.length > 0 && mobile.length <= 20);

  const big = await methodology.recommend({ assetTypes: ['web'], technologies: ['jwt'] });
  assert.ok(big.length <= 20);
});

test('nextPhase() gates pre-engagement on RoE and scope', () => {
  const empty = methodology.nextPhase({});
  assert.equal(empty.id, 'pre-engagement');
  assert.equal(empty.blocked, true);
  assert.match(empty.reason, /rules of engagement/i);
  assert.match(empty.reason, /scope/i);

  const noRoe = methodology.nextPhase({
    engagement: { scope: { targets: ['https://app.example.test'], cidrs: [], domains: [] } },
  });
  assert.equal(noRoe.id, 'pre-engagement');
  assert.equal(noRoe.blocked, true);
  assert.match(noRoe.reason, /roe\.accepted/);

  const noScope = methodology.nextPhase({
    engagement: { roe: { accepted: true }, scope: { targets: [], cidrs: [], domains: [] } },
  });
  assert.equal(noScope.id, 'pre-engagement');
  assert.equal(noScope.blocked, true);
  assert.match(noScope.reason, /scope is empty/i);

  const ready = methodology.nextPhase({
    engagement: { roe: { accepted: true }, scope: { targets: ['10.10.10.0/24'], cidrs: [], domains: [] } },
  });
  assert.equal(ready.id, 'pre-engagement');
  assert.equal(ready.blocked, false);
  assert.ok(ready.reason.length > 10);

  // Tolerant of missing/malformed fields.
  assert.doesNotThrow(() => methodology.nextPhase(null));
  assert.doesNotThrow(() => methodology.nextPhase({ phases: 'nonsense', engagement: null }));
});

test('nextPhase() advances one phase at a time and allows explicit backtracking', () => {
  const phases = (statuses) => DOMAIN_PHASES.map((id, index) => ({
    id,
    status: statuses[index] || 'pending',
  }));

  const gateState = {
    engagement: { roe: { accepted: true }, scope: { targets: ['app.example.test'], cidrs: [], domains: [] } },
  };

  // One step forward from pre-engagement is allowed.
  const recon = methodology.nextPhase({
    ...gateState,
    phases: phases(['done']),
  });
  assert.equal(recon.id, 'recon');
  assert.equal(recon.blocked, false);

  // Two steps forward is blocked and names the allowed next phase.
  const skip = methodology.nextPhase({
    ...gateState,
    phases: phases(['done']),
    target: 'exploitation',
  });
  assert.equal(skip.id, 'recon');
  assert.equal(skip.blocked, true);
  assert.equal(skip.requested, 'exploitation');
  assert.match(skip.reason, /cannot skip/i);

  // Explicit backtracking to a reached phase is allowed.
  const back = methodology.nextPhase({
    phases: phases(['done', 'done']),
    target: 'pre-engagement',
  });
  assert.equal(back.id, 'pre-engagement');
  assert.equal(back.blocked, false);
  assert.equal(back.backtrack, true);

  const backLater = methodology.nextPhase({
    phases: phases(['done', 'done', 'done', 'done']),
    target: 'recon',
  });
  assert.equal(backLater.id, 'recon');
  assert.equal(backLater.blocked, false);
  assert.equal(backLater.backtrack, true);

  // A running phase is reported as in progress rather than skipped.
  const running = methodology.nextPhase({
    phases: phases(['done', 'running']),
  });
  assert.equal(running.id, 'recon');
  assert.equal(running.running, true);

  // All phases complete.
  const allDone = methodology.nextPhase({ phases: phases(Array(9).fill('done')) });
  assert.equal(allDone.id, 'reporting');
  assert.equal(allDone.done, true);
  assert.match(allDone.reason, /complete/i);

  // Blocked phase is retried before later work.
  const blocked = methodology.nextPhase({
    phases: phases(['done', 'blocked']),
  });
  assert.equal(blocked.id, 'recon');
});

test('coverage() derives tested WSTG ids, phase counts, and OWASP counts', async () => {
  const allTests = await methodology.wstg();
  const state = {
    nodes: [
      { id: 'n1', type: 'intent', phase: 'recon', meta: { wstg: ['WSTG-INFO-01', 'INFO-02'] } },
      { id: 'n2', type: 'fact', phase: 'vulnerability-analysis', meta: { wstgIds: ['wstg-inpv-05'] } },
      { id: 'n3', type: 'finding', phase: 'vulnerability-analysis', owasp: ['A01'] },
      { id: 'n4', type: 'finding', owasp: ['A01:2021'] },
      { id: 'n5', type: 'finding', owasp: 'A03' },
      { id: 'n6', type: 'intent', meta: { wstg: ['WSTG-INFO-01'] } },
      { id: 'n7', type: 'intent', meta: { wstg: ['WSTG-NOPE-99'] } },
    ],
    findings: [
      { id: 'n3', type: 'finding', owasp: ['A01'] },
      { id: 'n4', type: 'finding', owasp: ['A01:2021'] },
      { id: 'n5', type: 'finding', owasp: 'A03' },
    ],
    assets: [{ id: 'a1', type: 'asset', assetType: 'web' }],
  };

  const result = methodology.coverage(state);
  assert.deepEqual(result.testedWstg, ['WSTG-INFO-01', 'WSTG-INFO-02', 'WSTG-INPV-05']);
  assert.equal(result.byPhase.recon, 2);
  assert.equal(result.byPhase['vulnerability-analysis'], 1);
  assert.equal(result.byPhase.reporting, 0);
  assert.equal(result.byOwasp.A01, 2);
  assert.equal(result.byOwasp.A03, 1);
  assert.equal(result.byOwasp.A02, 0);
  assert.ok(result.applicableWstg > 0);
  assert.equal(
    result.percent,
    Math.min(100, Math.round((3 / result.applicableWstg) * 100)),
  );

  const capped = methodology.coverage({
    nodes: allTests.map((entry) => ({
      type: 'intent',
      phase: 'vulnerability-analysis',
      meta: { wstg: [entry.id] },
    })),
    assets: [{ assetType: 'web' }],
  });
  assert.equal(capped.percent, 100);
  assert.equal(capped.testedWstg.length, allTests.length);

  const empty = methodology.coverage({});
  assert.equal(empty.percent, 0);
  assert.deepEqual(empty.testedWstg, []);
  assert.equal(empty.byPhase['pre-engagement'], 0);
  assert.doesNotThrow(() => methodology.coverage(undefined));
});

test('doctrine and presetPrefix are complete in English and Russian', () => {
  const en = doctrine();
  const ru = doctrine('ru');
  const prefixEn = presetPrefix('en');
  const prefixRu = presetPrefix('ru-RU');

  assert.equal(typeof en, 'string');
  assert.ok(en.length > 800 && en.length <= 2200);
  assert.equal(en, doctrine('EN'));
  assert.equal(prefixEn, presetPrefix());

  for (const lang of ['en', 'ru']) {
    const text = `${doctrine(lang)}\n${presetPrefix(lang)}`;
    assert.ok(!/undefined|null|NaN/.test(text), `placeholder found in ${lang} prompt`);
    assert.match(text, /scope/i);
    assert.match(text, /RoE/);
    assert.match(text, /PTES/);
    assert.match(text, /WSTG/);
    assert.match(text, /pentest_\*/);
    assert.match(text, /Safe mode/i);
  }

  assert.ok(/[А-Яа-я]/.test(ru), 'Russian doctrine must use Cyrillic');
  assert.match(ru, /авторизац|доказательств|оператор/i);
  assert.ok(ru.length <= 2600);
  assert.ok(prefixRu.length <= 800);
  assert.ok(/[А-Яа-я]/.test(prefixRu));
  assert.match(en, /least impact|least-impact/i);
  assert.match(en, /persistence/i);
  assert.match(en, /worm/i);
  assert.match(en, /exit code/i);
  assert.match(en, /UI language/i);
  assert.match(en, /report/i);
});

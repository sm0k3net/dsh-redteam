import test from 'node:test';
import assert from 'node:assert/strict';

import { createSkills, SKILL_CATEGORIES } from '../lib/host/skills.js';
import { PHASE_IDS } from '../lib/host/domain.js';
import { createMethodology } from '../lib/host/methodology.js';

const skills = createSkills();
const methodology = createMethodology();
const attack = await methodology.attack();
const wstg = await methodology.wstg();

const ATTACK_IDS = new Set(attack.map((entry) => entry.id));
const WSTG_IDS = new Set(wstg.map((entry) => entry.id));
const PHASE_IDS_SET = new Set(PHASE_IDS);
const CATEGORY_SET = new Set(SKILL_CATEGORIES);

const REQUIRED_STRING = ['id', 'title', 'phase', 'category', 'objective', 'whenToUse', 'safety', 'validation'];
const REQUIRED_ARRAYS = ['prerequisites', 'steps', 'tools', 'evidenceRequired', 'stopConditions'];
// Reference arrays are required to exist but may be empty: AD/privesc/lateral
// playbooks have no honest WSTG mapping, and reporting/QC is not an ATT&CK
// technique. The coverage test below enforces references where they apply.
const REF_ARRAYS = ['attackIds', 'wstgIds'];

const FORBIDDEN = [
  /\bworm/i,
  /self-propagat/i,
  /\bpersistence\b/i,
  /exfiltrat/i,
  /ransomware/i,
  /credential dump/i,
  /\bbackdoor\b/i,
  /\brootkit\b/i,
  /\bkeylogger\b/i,
  /\bC2\b/,
  /command and control/i,
  /mass exploit/i,
  /CVE-\d{4}-\d+/,
];

const allSkills = skills.list().map((entry) => skills.get(entry.id));

/** A minimal engagement snapshot for recommend(). */
function snapshot(phaseId, extra = {}) {
  return {
    engagement: { id: 'eng-test', mode: 'safe', scope: { targets: [], domains: [], cidrs: [], exclusions: [] } },
    phases: PHASE_IDS.map((id) => ({ id, status: id === phaseId ? 'running' : 'pending' })),
    nodes: [],
    ...extra,
  };
}

test('registry is bounded, unique, and covers every category and phase', () => {
  const list = skills.list({ limit: 100 });
  assert.ok(Array.isArray(list));
  assert.ok(list.length >= 14 && list.length <= 24, `expected 14-20 skills, got ${list.length}`);

  const ids = new Set();
  for (const entry of list) {
    assert.match(entry.id, /^[a-z0-9]+(?:-[a-z0-9]+)*$/, `bad skill id ${entry.id}`);
    assert.ok(!ids.has(entry.id), `duplicate skill id ${entry.id}`);
    ids.add(entry.id);
  }

  const categories = new Set(list.map((entry) => entry.category));
  for (const category of SKILL_CATEGORIES) {
    assert.ok(categories.has(category), `missing category ${category}`);
  }
  for (const category of categories) {
    assert.ok(CATEGORY_SET.has(category), `unknown category ${category}`);
  }

  for (const phase of PHASE_IDS) {
    if (phase === 'pre-engagement') continue;
    assert.ok(list.some((entry) => entry.phase === phase), `no skill for phase ${phase}`);
  }
  for (const entry of list) assert.ok(PHASE_IDS_SET.has(entry.phase), `bad phase ${entry.phase}`);
});

test('every skill has the required fields with sane types', () => {
  for (const skill of allSkills) {
    assert.ok(skill, 'skill must resolve through get()');
    for (const field of REQUIRED_STRING) {
      assert.equal(typeof skill[field], 'string', `${skill.id}.${field} must be a string`);
      assert.ok(skill[field].trim().length > 0, `${skill.id}.${field} must not be empty`);
    }
    for (const field of REQUIRED_ARRAYS) {
      assert.ok(Array.isArray(skill[field]), `${skill.id}.${field} must be an array`);
      assert.ok(skill[field].length > 0, `${skill.id}.${field} must not be empty`);
      for (const item of skill[field]) {
        assert.equal(typeof item, 'string', `${skill.id}.${field} entries must be strings`);
        assert.ok(item.trim().length > 0, `${skill.id}.${field} entries must not be empty`);
      }
    }
    for (const field of REF_ARRAYS) {
      assert.ok(Array.isArray(skill[field]), `${skill.id}.${field} must be an array`);
      for (const item of skill[field]) {
        assert.equal(typeof item, 'string', `${skill.id}.${field} entries must be strings`);
        assert.ok(item.trim().length > 0, `${skill.id}.${field} entries must not be empty`);
      }
    }
    assert.ok(Array.isArray(skill.tags), `${skill.id}.tags must be an array`);
    assert.ok(skill.prerequisites.length >= 2, `${skill.id} needs at least two prerequisites`);
    assert.ok(skill.steps.length >= 4 && skill.steps.length <= 10, `${skill.id} needs 4-10 steps`);
    assert.ok(skill.tools.length >= 2, `${skill.id} needs at least two tools`);
    assert.ok(skill.evidenceRequired.length >= 2, `${skill.id} needs at least two evidence items`);
    assert.ok(skill.stopConditions.length >= 2, `${skill.id} needs at least two stop conditions`);
  }
});

test('ATT&CK and WSTG references resolve against the shipped knowledge base', () => {
  let attackRefs = 0;
  let wstgRefs = 0;
  for (const skill of allSkills) {
    for (const id of skill.attackIds) {
      assert.match(id, /^T\d{4}$/, `${skill.id} has malformed ATT&CK id ${id}`);
      assert.ok(ATTACK_IDS.has(id), `${skill.id} references unknown ATT&CK id ${id}`);
      attackRefs += 1;
    }
    for (const id of skill.wstgIds) {
      assert.match(id, /^WSTG-[A-Z]{4}-\d{2}$/, `${skill.id} has malformed WSTG id ${id}`);
      assert.ok(WSTG_IDS.has(id), `${skill.id} references unknown WSTG id ${id}`);
      wstgRefs += 1;
    }
    if (!['reporting', 'evidence-qc'].includes(skill.category)) {
      assert.ok(
        skill.attackIds.length + skill.wstgIds.length > 0,
        `${skill.id} needs at least one ATT&CK or WSTG reference`,
      );
    }
  }
  assert.ok(attackRefs >= 20, `expected at least 20 ATT&CK references, got ${attackRefs}`);
  assert.ok(wstgRefs >= 20, `expected at least 20 WSTG references, got ${wstgRefs}`);
});

test('each skill states a proof requirement and safety boundary', () => {
  for (const skill of allSkills) {
    assert.match(skill.validation, /proof requirement:/i, `${skill.id} must state a proof requirement`);
    assert.match(skill.safety, /authoriz|scope|rules of engagement/i, `${skill.id} safety must name authorization`);
    assert.ok(skill.validation.length <= 300, `${skill.id}.validation is too long`);
    assert.ok(skill.safety.length <= 360, `${skill.id}.safety is too long`);
  }
});

test('no forbidden offensive content and no fabricated CVE identifiers', () => {
  const corpus = JSON.stringify(allSkills);
  for (const pattern of FORBIDDEN) {
    assert.doesNotMatch(corpus, pattern, `forbidden content matched ${pattern}`);
  }
});

test('text lengths are bounded for a compact UI', () => {
  for (const skill of allSkills) {
    assert.ok(skill.title.length <= 80, `${skill.id}.title is too long`);
    assert.ok(skill.objective.length <= 240, `${skill.id}.objective is too long`);
    assert.ok(skill.whenToUse.length <= 360, `${skill.id}.whenToUse is too long`);
    for (const step of skill.steps) assert.ok(step.length <= 220, `${skill.id} has an overlong step`);
    for (const tool of skill.tools) assert.ok(tool.length <= 40, `${skill.id} has an overlong tool name`);
    for (const tag of skill.tags) assert.ok(/^[a-z0-9-]+$/.test(tag), `${skill.id} has a bad tag ${tag}`);
  }
});

test('list filters by phase, category, tag, query, and limit', () => {
  const recon = skills.list({ phase: 'recon' });
  assert.ok(recon.length >= 2);
  assert.ok(recon.every((entry) => entry.phase === 'recon'));

  assert.deepEqual(
    skills.list({ phase: 'recon' }).map((entry) => entry.id),
    skills.list({ phase: 'RECON' }).map((entry) => entry.id),
  );
  assert.equal(skills.list({ phase: 'privesc' })[0].phase, 'privilege-escalation');
  assert.deepEqual(skills.list({ phase: 'not-a-phase' }), []);

  const injection = skills.list({ category: 'injection' });
  assert.ok(injection.length >= 2);
  assert.ok(injection.every((entry) => entry.category === 'injection'));
  assert.deepEqual(skills.list({ category: 'not-a-category' }), []);

  const kerberos = skills.list({ tag: 'kerberos' });
  assert.ok(kerberos.length >= 1);
  assert.ok(kerberos.every((entry) => entry.tags.includes('kerberos')));
  assert.deepEqual(skills.list({ tag: 'no-such-tag' }), []);

  const found = skills.list({ query: 'graphql' });
  assert.ok(found.some((entry) => entry.id === 'api-authorization-matrix'));
  const adQuery = skills.list({ query: 'kerberos delegation' });
  assert.ok(adQuery.some((entry) => entry.id === 'ad-ticket-and-account-proof'));
  assert.deepEqual(skills.list({ query: 'zzzz-not-present' }), []);

  assert.equal(skills.list({ limit: 2 }).length, 2);
  assert.equal(skills.list({ limit: 2 })[0].id, skills.list({ limit: 100 })[0].id);
  assert.ok(skills.list({ limit: 1000 }).length <= 24);

  const combined = skills.list({ phase: 'vulnerability-analysis', category: 'injection', limit: 5 });
  assert.ok(combined.length >= 2);
  assert.ok(combined.every((entry) => entry.phase === 'vulnerability-analysis' && entry.category === 'injection'));
});

test('list returns bounded compact descriptors and defensive copies', () => {
  const [first] = skills.list({ limit: 1 });
  assert.equal(first.steps, undefined);
  assert.equal(first.evidenceRequired, undefined);
  for (const field of ['id', 'title', 'phase', 'category', 'objective', 'tags', 'attackIds', 'wstgIds', 'validation']) {
    assert.ok(field in first, `compact descriptor is missing ${field}`);
  }
  assert.ok(first.objective.length <= 200);

  first.tags.push('mutated');
  const [again] = skills.list({ limit: 1 });
  assert.ok(!again.tags.includes('mutated'), 'list results must not mutate the registry');
});

test('get returns a full skill copy and undefined for unknowns', () => {
  const skill = skills.get('recon-external-footprint');
  assert.ok(skill);
  assert.equal(skill.phase, 'recon');
  assert.equal(skill.category, 'recon');
  assert.ok(skill.steps.length >= 4);
  assert.ok(skill.evidenceRequired.length >= 2);
  assert.match(skill.validation, /proof requirement:/i);

  assert.equal(skills.get('API-AUTHORIZATION-MATRIX').id, 'api-authorization-matrix');
  assert.equal(skills.get('  recon-external-footprint  ').id, 'recon-external-footprint');
  assert.equal(skills.get('does-not-exist'), undefined);
  assert.equal(skills.get(undefined), undefined);
  assert.equal(skills.get(42), undefined);

  skill.title = 'mutated';
  assert.equal(skills.get('recon-external-footprint').title, 'External footprint discovery');
});

test('recommend is deterministic, bounded, and phase-aware', () => {
  const empty = skills.recommend();
  assert.ok(Array.isArray(empty));
  assert.ok(empty.length >= 3 && empty.length <= 8);
  assert.deepEqual(empty, skills.recommend());
  assert.deepEqual(empty, skills.recommend(null));
  for (const entry of empty) {
    assert.ok(PHASE_IDS_SET.has(entry.phase));
    assert.equal(typeof entry.score, 'number');
    assert.ok(entry.score >= 0);
    assert.equal(typeof entry.reason, 'string');
    assert.ok(entry.reason.length <= 120);
  }

  for (const phase of PHASE_IDS) {
    if (phase === 'pre-engagement') continue;
    const ranked = skills.recommend(snapshot(phase));
    assert.ok(ranked.length >= 3 && ranked.length <= 8, `${phase} returned ${ranked.length} skills`);
    assert.equal(ranked[0].phase, phase, `${phase} should rank a ${phase} skill first`);
    assert.deepEqual(ranked, skills.recommend(snapshot(phase)), `${phase} must be deterministic`);
  }

  assert.equal(skills.recommend(snapshot('pre-engagement'))[0].phase, 'recon');
});

test('recommend uses findings, evidence, and asset hints', () => {
  const findingState = snapshot('reporting', {
    findings: [{ id: 'f1', type: 'finding', title: 'XSS' }],
    evidence: { count: 3, bytes: 2048, items: [] },
  });
  const ranked = skills.recommend(findingState);
  const categories = ranked.map((entry) => entry.category);
  assert.ok(categories.includes('reporting'), 'reporting skill must be recommended at the reporting phase');
  assert.ok(categories.includes('evidence-qc'), 'findings/evidence must surface the QC skill');

  const adState = snapshot('enumeration', {
    assets: [{ type: 'asset', kind: 'host', value: 'dc01.corp.local', service: 'ldap', title: 'Domain controller' }],
    nodes: [{ type: 'asset', kind: 'host', value: 'dc01.corp.local', service: 'ldap' }],
  });
  assert.ok(
    skills.recommend(adState).slice(0, 4).some((entry) => entry.category === 'active-directory'),
    'AD assets should boost Active Directory skills',
  );

  const apiState = snapshot('vulnerability-analysis', { api: { baseUrl: 'https://api.example.test/v1' } });
  assert.ok(
    skills.recommend(apiState).slice(0, 4).some((entry) => entry.category === 'api'),
    'API inventory should boost API skills',
  );

  const cloudState = snapshot('enumeration', {
    assets: [{ type: 'asset', kind: 'cloud', value: 's3://client-bucket', service: 'storage' }],
  });
  assert.ok(
    skills.recommend(cloudState).slice(0, 4).some((entry) => entry.category === 'cloud'),
    'cloud assets should boost cloud skills',
  );
});

test('recommend does not mutate its input', () => {
  const state = snapshot('exploitation', {
    findings: [{ id: 'f1', type: 'finding' }],
    evidence: { count: 1, items: [] },
    assets: [{ type: 'asset', kind: 'host', value: 'app.example.test' }],
  });
  const before = JSON.stringify(state);
  const first = skills.recommend(state);
  const second = skills.recommend(state);
  assert.deepEqual(first, second);
  assert.equal(JSON.stringify(state), before);
});

test('recommend ids are unique, resolvable, and score-sorted', () => {
  const ranked = skills.recommend(snapshot('exploitation'));
  const ids = new Set(ranked.map((entry) => entry.id));
  assert.equal(ids.size, ranked.length);
  for (const entry of ranked) assert.ok(skills.get(entry.id), `unknown id ${entry.id}`);
  for (let index = 1; index < ranked.length; index += 1) {
    assert.ok(ranked[index - 1].score >= ranked[index].score, 'recommendations must be score-sorted');
  }
});

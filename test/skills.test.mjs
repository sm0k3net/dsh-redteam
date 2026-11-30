import test from 'node:test';
import assert from 'node:assert/strict';

import { createSkills, SCAN_PROFILES, SKILL_CATEGORIES } from '../lib/host/skills.js';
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

/** Skills added for vulnerability-analysis coverage and validation quality. */
const VULN_QUALITY_SKILL_IDS = [
  'web-scan-coverage',
  'api-scan-coverage',
  'network-scan-coverage',
  'second-opinion-verifier',
  'exploit-search-and-chaining',
  'scan-rerun-quality-gate',
];

const EXPECTED_PROFILE_IDS = ['ad', 'api', 'cloud', 'network', 'web'];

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
  assert.ok(list.length >= 26 && list.length <= 32, `expected 26-32 skills, got ${list.length}`);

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

test('vulnerability-analysis quality skills exist with valid phase, category, and steps', () => {
  assert.equal(VULN_QUALITY_SKILL_IDS.length, 6);
  for (const id of VULN_QUALITY_SKILL_IDS) {
    const skill = skills.get(id);
    assert.ok(skill, `missing new skill ${id}`);
    assert.ok(PHASE_IDS_SET.has(skill.phase), `${id} has an invalid phase ${skill.phase}`);
    assert.ok(CATEGORY_SET.has(skill.category), `${id} has an invalid category ${skill.category}`);
    assert.ok(skill.steps.length >= 4, `${id} needs at least four steps`);
    assert.ok(skill.evidenceRequired.length >= 3, `${id} needs evidence requirements`);
  }

  assert.equal(skills.get('network-scan-coverage').phase, 'enumeration');
  assert.equal(skills.get('exploit-search-and-chaining').phase, 'exploitation');
  for (const id of VULN_QUALITY_SKILL_IDS.filter((entry) => !['network-scan-coverage', 'exploit-search-and-chaining'].includes(entry))) {
    assert.equal(skills.get(id).phase, 'vulnerability-analysis', `${id} belongs to vulnerability analysis`);
  }

  assert.ok(skills.list({ phase: 'vulnerability-analysis' }).length >= 8);
  assert.ok(skills.list({ category: 'scan-quality' }).length >= 2);
  assert.ok(skills.list({ category: 'validation' }).length >= 2);
});

test('scan coverage profiles exist for web, API, network, cloud, and AD', () => {
  assert.deepEqual(SCAN_PROFILES.map((profile) => profile.id).sort(), EXPECTED_PROFILE_IDS);

  for (const profile of SCAN_PROFILES) {
    assert.ok(profile.label.trim().length > 0, `${profile.id} needs a label`);
    assert.ok(profile.assetTypes.length >= 2, `${profile.id} needs asset types`);
    assert.ok(profile.phases.length >= 1, `${profile.id} needs phases`);
    for (const phase of profile.phases) assert.ok(PHASE_IDS_SET.has(phase), `${profile.id} has a bad phase`);
    assert.ok(profile.tools.length >= 5, `${profile.id} needs a defensible tool set`);
    for (const entry of profile.tools) {
      assert.equal(typeof entry.tool, 'string', `${profile.id} tool entry needs a tool`);
      assert.ok(entry.tool.length <= 40, `${profile.id} tool name is too long`);
      assert.equal(typeof entry.purpose, 'string');
      assert.ok(entry.purpose.trim().length > 0);
      assert.ok(entry.rate.trim().length > 0, `${profile.id}.${entry.tool} needs an explicit rate`);
    }
    assert.ok(profile.safeRate.length >= 40, `${profile.id} needs a safe-rate rule`);
    assert.ok(profile.evidence.length >= 3, `${profile.id} needs expected evidence`);
    assert.ok(profile.completion.length >= 2, `${profile.id} needs completion criteria`);
    assert.ok(profile.sanity.length >= 2, `${profile.id} needs sanity checks`);
    if (profile.nuclei !== null) {
      assert.ok(profile.nuclei.tags.length >= 1, `${profile.id} nuclei needs tags`);
      assert.ok(profile.nuclei.severities.length >= 1, `${profile.id} nuclei needs severities`);
      assert.match(profile.nuclei.flags, /-rl \d+/, `${profile.id} nuclei needs a rate flag`);
      assert.match(profile.nuclei.flags, /-jsonl/, `${profile.id} nuclei needs JSONL output`);
    }
  }

  const network = SCAN_PROFILES.find((profile) => profile.id === 'network');
  assert.ok(network.tools.some((entry) => entry.tool === 'nmap' && /-T3/.test(entry.rate)));
  const web = SCAN_PROFILES.find((profile) => profile.id === 'web');
  assert.ok(web.tools.some((entry) => entry.tool === 'nuclei'));
  assert.ok(web.tools.some((entry) => entry.tool === 'nikto' || entry.tool === 'whatweb'));
  assert.ok(web.tools.some((entry) => ['ffuf', 'gobuster'].includes(entry.tool)));
  assert.ok(web.tools.some((entry) => entry.tool === 'sqlmap'));
  assert.ok(web.tools.some((entry) => entry.tool === 'pentest_browser'));
  const api = SCAN_PROFILES.find((profile) => profile.id === 'api');
  assert.ok(api.tools.some((entry) => entry.tool === 'pentest_api_discover'));
  assert.ok(api.tools.some((entry) => entry.tool === 'pentest_api_fuzz'));

  assert.equal(skills.coverage('web').id, 'web');
  assert.equal(skills.coverage('WEB').id, 'web');
  assert.equal(skills.coverage('active directory').id, 'ad');
  assert.equal(skills.coverage('s3').id, 'cloud');
  assert.equal(skills.coverage('cidr').id, 'network');
  assert.equal(skills.coverage('bogus-type'), undefined);
  assert.equal(skills.coverage(undefined), undefined);
  assert.equal(skills.coverage(42), undefined);

  const copy = skills.coverage('web');
  copy.tools[0].tool = 'mutated';
  copy.evidence.push('mutated');
  assert.notEqual(skills.coverage('web').tools[0].tool, 'mutated');
  assert.ok(!skills.coverage('web').evidence.includes('mutated'));
  assert.ok(Object.isFrozen(SCAN_PROFILES));
  assert.ok(Object.isFrozen(SCAN_PROFILES[0].tools[0]));
});

test('quality gate, second-opinion, and chaining doctrine are encoded in skills', () => {
  const rerun = JSON.stringify(skills.get('scan-rerun-quality-gate')).toLowerCase();
  for (const term of ['partial', 'crashed', 'timed out', 'zero-result', 'wordlist', 'exit code', 'rerun', 'alternate-tool']) {
    assert.ok(rerun.includes(term), `quality gate must mention ${term}`);
  }

  const verifier = JSON.stringify(skills.get('second-opinion-verifier')).toLowerCase();
  for (const term of ['exploit-db', 'metasploit', 'nvd', 'cvss', 'cwe', 'false positive', 'exploitability', 'confidence', 'reproduce']) {
    assert.ok(verifier.includes(term), `second-opinion verifier must mention ${term}`);
  }

  const chain = JSON.stringify(skills.get('exploit-search-and-chaining')).toLowerCase();
  for (const term of ['chain', 'not-attempted', 'exploitability', 'reproduced', 'searchsploit']) {
    assert.ok(chain.includes(term), `exploit chaining skill must mention ${term}`);
  }

  const webCoverage = JSON.stringify(skills.get('web-scan-coverage')).toLowerCase();
  for (const term of ['nuclei', 'nikto', 'ffuf', 'sqlmap', 'browser', 'rate']) {
    assert.ok(webCoverage.includes(term), `web coverage skill must mention ${term}`);
  }
});

test('no forbidden offensive content and no fabricated CVE identifiers', () => {
  const corpus = JSON.stringify({ skills: allSkills, profiles: SCAN_PROFILES });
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
  assert.ok(skills.list({ limit: 1000 }).length <= 32);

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

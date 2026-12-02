/**
 * Offensive-security skills and playbooks for the Red Team plugin.
 *
 * A skill is a small, auditable playbook: when to reach for it, which steps and
 * tools it uses, what evidence it must leave behind, when to stop, and which
 * MITRE ATT&CK techniques and OWASP WSTG v4.2 test cases it maps to. The
 * library is pure data plus deterministic selection helpers; it never executes
 * a tool and never invents findings. Callers (tools, engine, UI) are expected
 * to record real evidence before treating any step as done.
 *
 * Grounding: the phase ids come from the PTES order used by domain.js
 * (pentest-standard.org), the test cases from OWASP WSTG v4.2, the techniques
 * from MITRE ATT&CK Enterprise, and the operating pattern from public agentic
 * pentest checklists (scoped recon → evidence-backed validation → closed
 * reporting). ATT&CK IDs and WSTG IDs reference the shipped knowledge base
 * (lib/host/knowledge/attack.json, wstg.json); the test suite verifies every
 * reference resolves. No CVE identifiers are claimed here on purpose.
 */

import { PHASE_IDS, PHASE_INDEX } from './domain.js';

/** Skill families used by list({category}) and by the drawer filter. */
export const SKILL_CATEGORIES = Object.freeze([
  'recon',
  'osint',
  'web',
  'api',
  'auth',
  'injection',
  'cloud',
  'active-directory',
  'exploitation',
  'privilege-escalation',
  'lateral-movement',
  'post-exploitation',
  'scan-quality',
  'validation',
  'evidence-qc',
  'reporting',
]);

/** Tolerant phase spellings accepted in filters and engagement snapshots. */
const PHASE_ALIASES = Object.freeze({
  preengagement: 'pre-engagement',
  'pre-engagement': 'pre-engagement',
  pre: 'pre-engagement',
  recon: 'recon',
  reconnaissance: 'recon',
  enum: 'enumeration',
  enumeration: 'enumeration',
  vuln: 'vulnerability-analysis',
  'vuln-analysis': 'vulnerability-analysis',
  'vulnerability-analysis': 'vulnerability-analysis',
  exploit: 'exploitation',
  exploitation: 'exploitation',
  privesc: 'privilege-escalation',
  priv: 'privilege-escalation',
  'privilege-escalation': 'privilege-escalation',
  lateral: 'lateral-movement',
  'lateral-movement': 'lateral-movement',
  post: 'post-exploitation',
  postexploit: 'post-exploitation',
  'post-exploitation': 'post-exploitation',
  report: 'reporting',
  reporting: 'reporting',
});

const DEFAULT_LIST_LIMIT = 100;
const MAX_LIST_LIMIT = 100;
const MIN_RECOMMEND = 3;
const MAX_RECOMMEND = 8;
const MAX_QUERY_TOKENS = 8;
const MAX_HINT_ASSETS = 40;

/** Safety vocabulary shared by every skill banner. */
const SAFE = 'Authorized scope and Rules of Engagement only; least intrusive check; stop on instability, ambiguity, or operator request.';

/**
 * Vulnerability-analysis scan coverage profiles per asset type.
 *
 * Each profile is the minimum defensible tool set for one asset class: what to
 * run (with rate-limiting flags), the expected evidence, the completion
 * criteria that allow a scan to count as coverage, and the sanity checks that
 * stop a failed or empty run from being reported as clean. The profiles are
 * advisory data for the agent and the report; they do not execute tools.
 */
export const SCAN_PROFILES = [
  {
    id: 'web',
    label: 'Web application',
    assetTypes: ['web', 'http', 'https', 'portal', 'application'],
    phases: ['enumeration', 'vulnerability-analysis'],
    tools: [
      { tool: 'httpx', purpose: 'Live host, status, title, redirect and technology fingerprint', rate: '-rl 20 -timeout 10 -silent' },
      { tool: 'whatweb', purpose: 'Server, framework and CMS fingerprint', rate: '-a 1 per host, one pass' },
      { tool: 'nikto', purpose: 'Configuration, default-file and disclosure checks', rate: '-Tuning 123b -Pause 1 -timeout 10' },
      { tool: 'nuclei', purpose: 'Template coverage for tech, exposure, cve and owasp classes', rate: '-rl 50 -c 10 -timeout 10 -jsonl' },
      { tool: 'ffuf', purpose: 'Content, virtual-host and parameter discovery', rate: '-rate 20 -t 5' },
      { tool: 'gobuster', purpose: 'Fallback directory and DNS discovery', rate: '-t 5 --delay 200ms' },
      { tool: 'sqlmap', purpose: 'Detection-only injection confirmation on mapped parameters', rate: '--level 1 --risk 1 --batch --threads 2' },
      { tool: 'pentest_browser', purpose: 'Authenticated flow, DOM, console and network verification', rate: 'one action at a time, no parallel crawlers' },
    ],
    nuclei: {
      templates: ['technologies', 'exposures', 'cves', 'misconfiguration'],
      tags: ['tech', 'exposure', 'cve', 'owasp', 'misconfig'],
      severities: ['critical', 'high', 'medium'],
      flags: '-rl 50 -c 10 -timeout 10 -jsonl -severity critical,high,medium',
    },
    safeRate: 'Start at 20 requests per second per host, cap concurrency at 10, and pause or halve the rate on any 429/503 or latency spike.',
    evidence: [
      'Every tool command with rate, timeout, template set or wordlist identifier',
      'Nuclei JSONL matches plus host-level request and match counts',
      'Content-discovery table with status, size and filter rationale',
      'Browser screenshot or request/response pair for each verified flow',
    ],
    completion: [
      'Fingerprint, configuration, template, content, injection and browser steps each have a recorded run',
      'Every candidate has a stored request/response or screenshot and a verdict from the second-opinion verifier',
      'Skipped checks list a reason and an explicit coverage gap in the report',
    ],
    sanity: [
      'Exit code is zero, stderr is empty of fatal errors, and parsed result counts match the raw output',
      'Zero matches are recorded as inconclusive until the same argv is rerun and the template/wordlist path is confirmed',
      'A WAF block, 403 page or timeout is treated as partial coverage, never as a clean host',
    ],
  },
  {
    id: 'api',
    label: 'API service',
    assetTypes: ['api', 'rest', 'graphql', 'openapi', 'swagger', 'soap'],
    phases: ['recon', 'enumeration', 'vulnerability-analysis'],
    tools: [
      { tool: 'httpx', purpose: 'Base URL, status, header and technology fingerprint', rate: '-rl 20 -timeout 10' },
      { tool: 'pentest_api_discover', purpose: 'OpenAPI/Swagger parsing, GraphQL introspection, path and JS mining', rate: 'probeLimit 25, maxRequests 40' },
      { tool: 'pentest_api_request', purpose: 'Single authenticated request with headers, body and redirect caps', rate: 'one request per step' },
      { tool: 'pentest_api_fuzz', purpose: 'Parameter fuzzing with baseline comparison and anomaly detection', rate: 'ratePerSecond 10, concurrency 3, maxRequests 100' },
      { tool: 'curl', purpose: 'Manual reproduction and header capture', rate: 'manual, one request at a time' },
      { tool: 'jq', purpose: 'Schema, token and response shaping without printing secrets', rate: 'local only' },
    ],
    nuclei: {
      templates: ['exposures', 'cves', 'api'],
      tags: ['api', 'graphql', 'swagger', 'exposure'],
      severities: ['critical', 'high', 'medium'],
      flags: '-rl 25 -c 5 -timeout 15 -jsonl -tags api,graphql,swagger',
    },
    safeRate: 'Stay at or below 10 requests per second, cap fuzz concurrency at 3, and stop the run when error rate or latency doubles against baseline.',
    evidence: [
      'Inventory of base URLs, specs, GraphQL operations and discovered paths',
      'Role-by-endpoint access matrix with the role and object used',
      'Fuzz anomalies with baseline and probe responses side by side',
      'Request/response pairs for every authorization or injection candidate',
    ],
    completion: [
      'Every discovered endpoint is marked tested, skipped with a reason, or out of scope',
      'Auth roles, tenant boundaries, object and function authorization, and input handling each have a recorded check',
      'Truncated discovery or fuzz runs carry a truncation reason and a rerun record',
    ],
    sanity: [
      'An empty OpenAPI or GraphQL result is checked against a known endpoint before being reported as no API',
      '401/403 on the whole inventory is tested with an issued role before being called authorization-safe',
      'Rate-limited or partially crawled inventories are labelled partial, never complete',
    ],
  },
  {
    id: 'network',
    label: 'Network host or range',
    assetTypes: ['host', 'ip', 'cidr', 'network', 'service'],
    phases: ['recon', 'enumeration'],
    tools: [
      { tool: 'nmap', purpose: 'Host discovery, top-ports, service/version and safe NSE categories', rate: '-T3 --max-rate 100 --max-retries 2' },
      { tool: 'masscan', purpose: 'Wide-range discovery only when the rate and window are agreed', rate: '--rate 100, explicit target list' },
      { tool: 'naabu', purpose: 'Fast port pre-scan feeding nmap version detection', rate: '-rate 100 -timeout 1000' },
      { tool: 'httpx', purpose: 'HTTP service confirmation on discovered web ports', rate: '-rl 20' },
      { tool: 'dig', purpose: 'PTR and forward-confirmed reverse DNS for each address', rate: 'one query per address' },
    ],
    nuclei: null,
    safeRate: 'Conservative timing only (-T3 or lower, explicit --max-rate); never raise the rate on a production range without operator agreement.',
    evidence: [
      'Exact address list, exclusions check and scan command with timing flags',
      'Port/service table with version, state and timestamp',
      'NSE script output for safe/default categories only',
      'Rerun comparison for any timed-out, filtered or partial range',
    ],
    completion: [
      'Every in-scope address has a discovery result: up with ports, up with no ports, or filtered with a reason',
      'Open ports have version evidence and a mapped asset',
      'Filtered, rate-limited or timed-out ranges are marked partial and scheduled for rerun',
    ],
    sanity: [
      'Scan duration and packet counts are plausible for the range size; an instant empty result is a failure, not a clean range',
      'Filtered ports are not reported as closed',
      'Scans that hit a rate limit or the timeout budget are rerun with a wider window or narrower target set',
    ],
  },
  {
    id: 'cloud',
    label: 'Cloud account or hosted asset',
    assetTypes: ['cloud', 'aws', 'azure', 'gcp', 'bucket', 'storage', 'serverless'],
    phases: ['recon', 'enumeration', 'vulnerability-analysis'],
    tools: [
      { tool: 'dig', purpose: 'CNAME, certificate and provider attribution', rate: 'one resolver pass' },
      { tool: 'httpx', purpose: 'Hosted endpoint fingerprint and header review', rate: '-rl 20' },
      { tool: 'curl', purpose: 'Single read-only storage or metadata exposure proof', rate: 'one GET per object, no listing' },
      { tool: 'jq', purpose: 'Redact and shape provider JSON locally', rate: 'local only' },
      { tool: 'nuclei', purpose: 'Cloud exposure and misconfiguration templates where authorized', rate: '-rl 25 -c 5 -tags cloud,exposure' },
    ],
    nuclei: {
      templates: ['exposures', 'misconfiguration', 'cloud'],
      tags: ['cloud', 'exposure', 'misconfig', 's3', 'azure', 'gcp'],
      severities: ['critical', 'high'],
      flags: '-rl 25 -c 5 -timeout 15 -jsonl -tags cloud,exposure,misconfig',
    },
    safeRate: 'At most 5 requests per second per provider endpoint; never enumerate object listings or cross-tenant resources.',
    evidence: [
      'DNS or certificate chain tying the asset to the provider and account',
      'Single-object response with status and a redacted sample',
      'Scope note confirming read-only access and no account or ACL change',
      'Provider-side identifier or region where available',
    ],
    completion: [
      'Every in-scope account, region, storage name and hosted endpoint is accounted for',
      'Each exposure has a read-only proof with a redacted sample',
      'Write, delete and IAM actions are recorded as not performed',
    ],
    sanity: [
      'A 403 or AccessDenied is not evidence of a secure bucket; check anonymous read and authenticated read separately',
      'Provider throttling and partial pagination are recorded as incomplete coverage',
      'Cloud metadata access is only tested through an authorized SSRF proof, never by direct host probing',
    ],
  },
  {
    id: 'ad',
    label: 'Active Directory domain',
    assetTypes: ['active-directory', 'ad', 'ldap', 'kerberos', 'smb', 'domain-controller'],
    phases: ['enumeration', 'vulnerability-analysis', 'exploitation'],
    tools: [
      { tool: 'nmap', purpose: 'Domain-controller ports and safe LDAP/SMB NSE discovery', rate: '-T3 -Pn --script ldap-rootdse,smb-os-discovery,smb2-security-mode' },
      { tool: 'enum4linux-ng', purpose: 'Share, user, group and policy enumeration', rate: 'one pass, read-only' },
      { tool: 'netexec', purpose: 'SMB/LDAP signing, dialect and access checks with the issued account', rate: 'one account, no password spraying' },
      { tool: 'ldapsearch', purpose: 'Bounded read-only LDAP queries against the directory', rate: 'page size 100, one query class at a time' },
      { tool: 'kerbrute', purpose: 'Single-account Kerberos pre-auth validation where authorized', rate: 'one request per designated test account' },
      { tool: 'bloodhound-python', purpose: 'Read-only path collection for privilege relationships', rate: 'one collection pass' },
    ],
    nuclei: null,
    safeRate: 'Read-only queries with one issued account; respect lockout thresholds, cap LDAP page size at 100, and stop at the first lockout or alert.',
    evidence: [
      'Issued account, query command and timestamp for each enumeration pass',
      'Redacted LDAP/SMB excerpts for confirmed users, groups, shares and trusts',
      'SMB signing and domain policy capture',
      'Query counts, lockout threshold and a statement that the directory was not exported',
    ],
    completion: [
      'Users, groups, computers, trusts, services and policy each have a recorded check',
      'Every privilege path candidate has a source object and an evidence id',
      'Lockout, rate or scope limits that stopped collection are listed as gaps',
    ],
    sanity: [
      'Anonymous and authenticated results are compared; anonymous success is not reported as authorized access',
      'A query that times out or hits the size limit is paginated or split and rerun',
      'No password guessing, spraying or account lockout is performed during coverage scans',
    ],
  },
];

const SCAN_PROFILE_ALIASES = Object.freeze({
  web: 'web',
  http: 'web',
  https: 'web',
  api: 'api',
  rest: 'api',
  graphql: 'api',
  network: 'network',
  net: 'network',
  host: 'network',
  ip: 'network',
  cidr: 'network',
  cloud: 'cloud',
  aws: 'cloud',
  azure: 'cloud',
  gcp: 'cloud',
  s3: 'cloud',
  ad: 'ad',
  'active-directory': 'ad',
  activedirectory: 'ad',
  ldap: 'ad',
  kerberos: 'ad',
});

const SCAN_PROFILE_INDEX = new Map(SCAN_PROFILES.map((profile) => [profile.id, profile]));

/**
 * The skill registry. Each entry is a complete playbook; `validation` states
 * the proof the operator must hold before the skill counts as successful.
 */
const SKILLS = [
  {
    id: 'recon-external-footprint',
    title: 'External footprint discovery',
    phase: 'recon',
    category: 'recon',
    tags: ['dns', 'certificates', 'subdomains', 'passive'],
    objective:
      'Map the externally visible domain, host, and certificate footprint of in-scope targets without touching internal systems.',
    whenToUse:
      'At engagement start, when scope adds a domain, or when a new subsidiary/brand appears and passive discovery is preferable before active probing.',
    prerequisites: [
      'Scope lists the domains and exclusions that are authorized for discovery',
      'Passive sources and public resolution are allowed by the Rules of Engagement',
      'A working directory exists for evidence capture',
    ],
    steps: [
      'Confirm in-scope domains, exclusions, and third-party hosting that must not be probed.',
      'Collect public DNS, certificate-transparency, and subdomain data for each authorized domain.',
      'Resolve discovered names, recording CDN or WAF fronting before any active request.',
      'Fingerprint public HTTP endpoints at a low rate with whatweb and httpx.',
      'Record hosts, services, technologies, and certificate metadata as assets with source references.',
      'Hand the prioritized surface to enumeration and note dead or parked names.',
    ],
    tools: ['amass', 'subfinder', 'dnsx', 'httpx', 'whatweb', 'whois', 'dig', 'curl'],
    evidenceRequired: [
      'Discovery command lines with timestamps and rate limits',
      'Asset table covering host, address, service, and technology',
      'Certificate-transparency or DNS source reference for each new host',
      'CDN/WAF observation for fronted endpoints',
    ],
    stopConditions: [
      'Discovery reaches third-party or explicitly excluded infrastructure',
      'Public sources expose personal data beyond the agreed minimum',
      'Rate limiting or terms of service block the source',
    ],
    attackIds: ['T1595', 'T1590', 'T1589'],
    wstgIds: ['WSTG-INFO-01', 'WSTG-INFO-04', 'WSTG-CONF-10'],
    validation:
      'Proof requirement: every asset must cite the command and the public source that produced it; names that cannot be resolved stay marked unverified.',
    safety: SAFE,
  },
  {
    id: 'recon-service-discovery',
    title: 'Service and port discovery',
    phase: 'recon',
    category: 'recon',
    tags: ['nmap', 'ports', 'services', 'tls'],
    objective:
      'Enumerate reachable TCP services and versions on in-scope hosts with bounded, low-rate scans.',
    whenToUse:
      'When the scope contains IP addresses, CIDRs, or resolved hosts, and the engagement needs a defensible port and service inventory.',
    prerequisites: [
      'Target addresses are inside the accepted scope',
      'Scan window and rate limits are agreed with the operator',
      'Raw-socket capability is available in the toolbox or host fallback',
    ],
    steps: [
      'Confirm the exact address list against scope and exclusions.',
      'Run host discovery and a top-ports scan with conservative timing.',
      'Add service and version detection only on open ports, keeping timing bounded.',
      'Capture TLS certificate and protocol details for exposed TLS services.',
      'Map each open service to an asset and note filtered or closed ranges.',
      'Record scan profile, rate, and duration with the results.',
    ],
    tools: ['nmap', 'masscan', 'httpx', 'dig', 'openssl'],
    evidenceRequired: [
      'Scan command with timing and rate flags',
      'Port and service table with timestamps',
      'Representative raw scan excerpt for the report appendix',
      'Excluded-range check confirming no out-of-scope address was contacted',
    ],
    stopConditions: [
      'Scan crosses an excluded range or third-party address',
      'Service instability or saturation is observed',
      'Intrusion-detection or client contact asks for a pause',
    ],
    attackIds: ['T1595', 'T1046'],
    wstgIds: ['WSTG-INFO-02', 'WSTG-INFO-04', 'WSTG-CONF-01'],
    validation:
      'Proof requirement: the inventory must match a stored scan output, and every open port must be attributable to an in-scope address.',
    safety: `${SAFE} Scan only listed addresses at an agreed rate; no evasion, spoofing, or amplification.`,
  },
  {
    id: 'osint-identity-exposure',
    title: 'OSINT identity and exposure review',
    phase: 'recon',
    category: 'osint',
    tags: ['osint', 'breach', 'leak', 'people', 'domains'],
    objective:
      'Collect public identity, domain, and leak-exposure intelligence about the client without contacting staff or buying private data.',
    whenToUse:
      'When the engagement includes external reconnaissance or a leak-posture review and the client authorizes open-source collection about the organization.',
    prerequisites: [
      'Written authorization for OSINT and the services to be used',
      'Data-minimization rule agreed for personal information',
      'Provider keys are configured outside the evidence vault',
    ],
    steps: [
      'Document the authorized OSINT questions and the personal-data limit.',
      'Query sanctioned sources for domains, public records, and known exposure.',
      'Separate verified observations from leads and label confidence explicitly.',
      'Store the canonical source URL and retrieval time for every record.',
      'Redact personal identifiers in anything that will be shared or reported.',
      'Convert only verified observations into facts or assets.',
    ],
    tools: ['theharvester', 'whois', 'dig', 'curl', 'jq'],
    evidenceRequired: [
      'Source URL and retrieval timestamp per observation',
      'Redacted excerpt supporting each claim',
      'Confidence label separating fact from lead',
      'Note of sources that were deliberately not used',
    ],
    stopConditions: [
      'Collection would require pretexting, contact with staff, or paying for stolen data',
      'Personal data exceeds the agreed minimum',
      'A source forbids automated querying or requires account sharing',
    ],
    attackIds: ['T1589', 'T1590'],
    wstgIds: ['WSTG-INFO-01', 'WSTG-INFO-05'],
    validation:
      'Proof requirement: each OSINT fact keeps its canonical source and retrieval time; unverified leads never become findings.',
    safety: `${SAFE} Public sources only; no pretexting, no purchased breach data, and the minimum personal data retained and redacted.`,
  },
  {
    id: 'enumeration-web-surface',
    title: 'Web surface and route mapping',
    phase: 'enumeration',
    category: 'web',
    tags: ['crawl', 'endpoints', 'forms', 'javascript'],
    objective:
      'Build an authenticated and unauthenticated map of application routes, forms, parameters, and client-side API calls.',
    whenToUse:
      'Once a web target answers, before configuration review or injection testing, so later checks have a precise entry-point list.',
    prerequisites: [
      'Web application host and base URLs are in scope',
      'Test accounts are issued for each role that must be mapped',
      'The crawl rate and directory-list size are agreed',
    ],
    steps: [
      'Crawl the application with the browser controller and record navigation boundaries.',
      'Enumerate directories and files with a small, agreed wordlist at a low rate.',
      'Extract forms, parameters, scripts, and observed API calls from page sources.',
      'Repeat the crawl for each issued role and note where access differs.',
      'Deduplicate entry points and attach a request or screenshot to each route.',
      'Mark guessed or unconfirmed paths as unverified in the inventory.',
    ],
    tools: ['pentest_browser', 'gobuster', 'ffuf', 'httpx', 'whatweb', 'curl'],
    evidenceRequired: [
      'Crawl and enumeration commands with rate limits',
      'Entry-point inventory with method, parameters, and role',
      'Raw request/response or screenshot per confirmed entry point',
      'Authentication boundary notes for each role',
    ],
    stopConditions: [
      'Crawling follows links to third-party or excluded hosts',
      'The test session expires or is locked',
      'Enumeration triggers a defensive block or service degradation',
    ],
    attackIds: ['T1592', 'T1595'],
    wstgIds: ['WSTG-INFO-06', 'WSTG-INFO-07', 'WSTG-INFO-10', 'WSTG-CONF-05'],
    validation:
      'Proof requirement: every route or parameter claim links to a captured request/response or a screenshot; guessed paths remain unverified.',
    safety: `${SAFE} Keep directory lists small and rates low; never crawl out of scope or brute-force authentication here.`,
  },
  {
    id: 'web-configuration-review',
    title: 'Web configuration review',
    phase: 'vulnerability-analysis',
    category: 'web',
    tags: ['headers', 'tls', 'cookies', 'cors', 'csp'],
    objective:
      'Review transport, header, cookie, CORS, and framework configuration for exploitable weaknesses.',
    whenToUse:
      'After the web surface is mapped, when the report needs defensible configuration findings rather than speculative ones.',
    prerequisites: [
      'Baseline endpoints and roles are known from enumeration',
      'Read-only HTTP access is authorized',
      'TLS and header checks do not require intrusive payloads',
    ],
    steps: [
      'Capture baseline response headers from each host, role, and error path.',
      'Check TLS versions, ciphers, and HSTS behavior with a read-only scan.',
      'Inspect cookie attributes: Secure, HttpOnly, SameSite, scope, and lifetime.',
      'Test CORS origin reflection with a single controlled origin.',
      'Review admin interfaces, default files, and verbose error output for exposure.',
      'Confirm each anomaly against a second response before recording a finding.',
    ],
    tools: ['pentest_web_assess', 'curl', 'nmap', 'openssl', 'nikto'],
    evidenceRequired: [
      'Raw response headers for every confirmed configuration issue',
      'TLS scan output with protocol and cipher detail',
      'Cookie capture showing the offending attribute',
      'Screenshot or response excerpt for exposed admin or error pages',
    ],
    stopConditions: [
      'A check would require changing server configuration',
      'Load or header flooding could affect availability',
      'The host resolves outside the accepted scope',
    ],
    attackIds: ['T1592', 'T1190'],
    wstgIds: ['WSTG-CONF-02', 'WSTG-CONF-06', 'WSTG-CONF-07', 'WSTG-CLNT-07', 'WSTG-CRYP-01', 'WSTG-ERRH-02'],
    validation:
      'Proof requirement: each configuration finding quotes the exact header, TLS parameter, or cookie attribute from a live response.',
    safety: `${SAFE} Read-only checks; no configuration changes, no load generation, no denial-of-service probes.`,
  },
  {
    id: 'enumeration-cloud-posture',
    title: 'Cloud exposure review',
    phase: 'enumeration',
    category: 'cloud',
    tags: ['cloud', 'storage', 'iam', 'metadata'],
    objective:
      'Identify in-scope cloud-hosted assets and public storage or identity exposure without modifying cloud state.',
    whenToUse:
      'When target hostnames resolve to cloud providers or the client lists cloud accounts and storage in scope.',
    prerequisites: [
      'Cloud provider, accounts, and regions are named in scope',
      'Read-only public checks are authorized',
      'Write, delete, and IAM operations are explicitly out of scope',
    ],
    steps: [
      'Confirm provider, account aliases, regions, and storage names in scope.',
      'Resolve hostnames and certificates to cloud services and regions.',
      'Probe candidate public storage endpoints with a single read-only request.',
      'Check for public identity or configuration endpoints exposed by the application.',
      'Record account, region, and exposure evidence without listing object contents.',
      'Escalate any confirmed public bucket or identity exposure as a finding with a redacted sample.',
    ],
    tools: ['dig', 'curl', 'httpx', 'jq'],
    evidenceRequired: [
      'DNS or certificate chain tying the asset to the provider',
      'Storage URL with response status and redacted listing excerpt',
      'Timestamped request/response pair for each exposure',
      'Scope note confirming no write or tenant-wide action was taken',
    ],
    stopConditions: [
      'A check needs authenticated cloud API calls that are not authorized',
      'Enumeration would reach another tenant or provider account',
      'Storage exposes personal data beyond a minimal redacted sample',
    ],
    attackIds: ['T1590', 'T1078'],
    wstgIds: ['WSTG-CONF-11', 'WSTG-INFO-10'],
    validation:
      'Proof requirement: public-exposure findings include the exact URL, HTTP status, and a redacted sample; no bulk object download.',
    safety: `${SAFE} Read-only and single-object proof only; no writes, ACL changes, or bulk listing.`,
  },
  {
    id: 'enumeration-active-directory',
    title: 'Active Directory enumeration',
    phase: 'enumeration',
    category: 'active-directory',
    tags: ['ldap', 'smb', 'kerberos', 'domain'],
    objective:
      'Enumerate domain users, groups, trusts, and reachable services from an authorized internal position.',
    whenToUse:
      'When an internal foothold exists and the engagement authorizes directory enumeration.',
    prerequisites: [
      'An authorized low-privilege domain account and vantage host',
      'Domain controllers and member servers are inside scope',
      'Lockout thresholds and query limits are known',
    ],
    steps: [
      'Confirm the internal vantage point and every in-scope domain controller.',
      'Run a bounded anonymous LDAP query, then repeat with the issued account.',
      'Review SMB signing, dialect, and share metadata without opening user data.',
      'Enumerate users, groups, trusts, and password-policy thresholds with read-only queries.',
      'Label every node as user, group, computer, or trust and correlate with assets.',
      'Record query strings and result counts, not full directory exports.',
    ],
    tools: ['enum4linux', 'smbclient', 'nbtscan', 'ldapsearch', 'nmap', 'netexec'],
    evidenceRequired: [
      'Query commands, account used, and timestamps',
      'Redacted LDAP excerpts for confirmed objects',
      'SMB signing/share metadata capture',
      'Query-count and rate notes proving the run stayed bounded',
    ],
    stopConditions: [
      'Account lockout threshold is approached',
      'A query would touch an excluded domain controller',
      'The issued credential expires or is revoked',
    ],
    attackIds: ['T1087', 'T1069', 'T1046', 'T1018'],
    wstgIds: [],
    validation:
      'Proof requirement: each identity or share claim cites the query and a redacted excerpt; the full directory is never exported.',
    safety: `${SAFE} Read-only queries with one authorized account; no password guessing; obey lockout thresholds and stop at the first lockout.`,
  },
  {
    id: 'auth-credential-and-lockout',
    title: 'Authentication strength and lockout',
    phase: 'vulnerability-analysis',
    category: 'auth',
    tags: ['login', 'mfa', 'lockout', 'defaults'],
    objective:
      'Validate authentication strength, lockout behavior, MFA enforcement, and default-credential exposure with bounded attempts.',
    whenToUse:
      'When login, registration, password reset, or MFA flows are in scope and test accounts are available.',
    prerequisites: [
      'Dedicated test accounts exist for each role',
      'Lockout testing and attempt caps are agreed with the operator',
      'Password policy and lockout threshold are known from enumeration',
    ],
    steps: [
      'Capture a baseline successful and failed login exchange.',
      'Check documented vendor defaults once per product, never for real users.',
      'Compare responses for valid, invalid, and locked usernames with a small sample.',
      'Test lockout behavior against one designated test account only.',
      'Review password-reset, remember-me, and MFA fallback paths for bypasses.',
      'Stop at the first confirmed weak credential or bypass and record minimal proof.',
    ],
    tools: ['hydra', 'medusa', 'curl', 'pentest_browser', 'jq'],
    evidenceRequired: [
      'Exact login request and observed response for one success or failure',
      'Attempt counter and lockout observation for the designated account',
      'Screenshot or response for any MFA or reset bypass',
      'Redaction note confirming no valid secret is stored',
    ],
    stopConditions: [
      'Attempts approach the account lockout threshold',
      'MFA prompts would reach a real user device',
      'A credential is confirmed, or access would exceed the agreed proof',
    ],
    attackIds: ['T1110', 'T1078'],
    wstgIds: ['WSTG-ATHN-02', 'WSTG-ATHN-03', 'WSTG-ATHN-04', 'WSTG-ATHN-07', 'WSTG-IDNT-04'],
    validation:
      'Proof requirement: a single authentication exchange with the exact request and observed result; valid secrets are never retained in evidence.',
    safety: `${SAFE} Cap attempts per account and per hour; test lockout only on a designated account; never target real user mailboxes or MFA devices.`,
  },
  {
    id: 'session-token-handling',
    title: 'Session and token handling',
    phase: 'vulnerability-analysis',
    category: 'auth',
    tags: ['session', 'jwt', 'cookies', 'csrf'],
    objective:
      'Test session issuance, rotation, expiry, fixation, CSRF protection, and token validation.',
    whenToUse:
      'When authenticated flows are in scope and both a normal user and a privileged test account are available.',
    prerequisites: [
      'Two test accounts of different privilege levels',
      'Session and cookie handling is authorized for tampering tests',
      'Test sessions can be invalidated without affecting real users',
    ],
    steps: [
      'Capture login, refresh, and logout exchanges including every cookie and token.',
      'Inspect cookie attributes and client-side token storage.',
      'Test session fixation by supplying a known identifier before authentication.',
      'Verify logout and expiry invalidate the session server-side.',
      'Test CSRF token presence, uniqueness, and reuse across requests.',
      'Tamper with token claims and signature to check server-side validation.',
    ],
    tools: ['pentest_browser', 'curl', 'jwt_tool', 'jq'],
    evidenceRequired: [
      'Redacted cookie or token capture before and after each change',
      'Matched pre/post requests for fixation, logout, and CSRF tests',
      'Screenshot of the affected flow',
      'Confirmation test sessions were invalidated afterwards',
    ],
    stopConditions: [
      'A real-user session would be hijacked or replayed',
      'Logout testing would disrupt other testers or users',
      'Token tampering could escalate beyond the agreed proof',
    ],
    attackIds: ['T1550', 'T1078'],
    wstgIds: ['WSTG-SESS-02', 'WSTG-SESS-03', 'WSTG-SESS-05', 'WSTG-SESS-06', 'WSTG-ATHN-01'],
    validation:
      'Proof requirement: show the exact cookie or token before and after the change with secrets redacted; a screenshot alone is not sufficient.',
    safety: `${SAFE} Use issued test accounts; never reuse a real-user session; invalidate test sessions when finished.`,
  },
  {
    id: 'api-authorization-matrix',
    title: 'API authorization matrix',
    phase: 'vulnerability-analysis',
    category: 'api',
    tags: ['api', 'idor', 'bola', 'graphql', 'openapi'],
    objective:
      'Verify object- and function-level authorization across API roles and tenants.',
    whenToUse:
      'After API discovery, when multiple roles or tenants exist and the report must distinguish broken access control from missing authentication.',
    prerequisites: [
      'API inventory from discovery with base URLs and specs',
      'Test accounts for each role and tenant',
      'Test objects can be created without touching customer records',
    ],
    steps: [
      'Load the OpenAPI or GraphQL inventory and list object and function endpoints.',
      'Build a role-by-endpoint matrix with expected access per role.',
      'Create test objects and request them with a second role or tenant.',
      'Test function-level authorization on admin or internal endpoints.',
      'Check schema over-posting on fields that should be server-controlled.',
      'Record matched request pairs and the minimum returned identifier.',
    ],
    tools: ['pentest_api_discover', 'pentest_api_request', 'pentest_api_fuzz', 'curl', 'jq'],
    evidenceRequired: [
      'Matched request pair differing only in role or object id',
      'Returned object identifier, redacted, proving cross-role access',
      'Endpoint inventory excerpt and expected-access matrix',
      'Rate and request-counter notes',
    ],
    stopConditions: [
      'A test would modify or delete another tenant record',
      'Rate limits or error budgets are exhausted',
      'A tenant boundary breaks and exposes real data beyond a minimal sample',
    ],
    attackIds: ['T1078', 'T1190'],
    wstgIds: ['WSTG-APIT-01', 'WSTG-ATHZ-02', 'WSTG-ATHZ-04', 'WSTG-IDNT-01'],
    validation:
      'Proof requirement: an authorization bypass needs a matched request pair differing only in role or object id, plus the redacted identifier returned.',
    safety: `${SAFE} Prefer test objects over customer data; never modify or delete foreign records; cap requests per minute.`,
  },
  {
    id: 'injection-sql-and-command',
    title: 'SQL and command injection validation',
    phase: 'vulnerability-analysis',
    category: 'injection',
    tags: ['sqli', 'command-injection', 'ssti', 'xss'],
    objective:
      'Confirm injection classes with minimal, non-destructive payloads and prove impact without altering data.',
    whenToUse:
      'When parameters, forms, or API fields accept structured input and the engagement authorizes active payload testing.',
    prerequisites: [
      'Entry points and parameter contexts are mapped',
      'Detection-only testing is authorized; time-based tests need explicit approval',
      'Request budget and rate limits are agreed',
    ],
    steps: [
      'Classify each parameter context: numeric, string, JSON, header, or template.',
      'Run detection-only payloads first and compare baseline responses.',
      'Confirm with a minimal arithmetic or version expression, not a data query.',
      'Use time-based checks only when authorized, with a single bounded delay.',
      'Capture the exact payload, request, and response proving execution.',
      'Stop before any write, file access, or record enumeration.',
    ],
    tools: ['sqlmap', 'pentest_api_fuzz', 'ffuf', 'curl'],
    evidenceRequired: [
      'Exact request with payload and the confirming response',
      'Baseline response for comparison',
      'Database banner or arithmetic proof, redacted',
      'Timing measurements when a time-based check was used',
    ],
    stopConditions: [
      'A payload would modify, delete, or lock data',
      'Request volume triggers a defensive block',
      'Output would include customer records or credentials',
    ],
    attackIds: ['T1190', 'T1059'],
    wstgIds: ['WSTG-INPV-01', 'WSTG-INPV-05', 'WSTG-INPV-12', 'WSTG-INPV-18'],
    validation:
      'Proof requirement: one reproducible request demonstrating execution or access with the minimum output; tables and user records are never extracted.',
    safety: `${SAFE} Detection-first and lowest-risk payloads; no stacked destructive queries, file writes, or OS commands beyond one benign proof.`,
  },
  {
    id: 'ssrf-and-path-traversal',
    title: 'SSRF and path traversal',
    phase: 'vulnerability-analysis',
    category: 'injection',
    tags: ['ssrf', 'lfi', 'traversal', 'redirect'],
    objective:
      'Test server-side request forgery and path traversal using the internal proof endpoints authorized for the engagement.',
    whenToUse:
      'When URLs, callbacks, file paths, or redirect targets are user-controlled and outbound requests can be observed.',
    prerequisites: [
      'A controlled callback or allowlisted proof endpoint exists',
      'Internal destinations that may be requested are named in scope',
      'Reading a known benign file on the target is authorized',
    ],
    steps: [
      'Identify parameters that accept URLs, hostnames, file names, or paths.',
      'Send one request to the controlled callback and verify it arrives.',
      'Test localhost and internal service reachability only for authorized destinations.',
      'Prove traversal with one known benign file outside the intended directory.',
      'Inspect redirect handling for chained or allowlisted-bypass targets.',
      'Capture the exact request and the callback or file excerpt.',
    ],
    tools: ['curl', 'ffuf', 'pentest_api_fuzz', 'jq'],
    evidenceRequired: [
      'Request containing the SSRF or traversal payload',
      'Callback log entry with timestamp and source address',
      'Benign file excerpt proving traversal',
      'Scope note confirming no internal scan was performed',
    ],
    stopConditions: [
      'Cloud metadata returns secrets: stop at the first minimal proof',
      'The vector would reach an excluded internal host or third party',
      'Reading beyond the single agreed benign file',
    ],
    attackIds: ['T1190', 'T1552'],
    wstgIds: ['WSTG-INPV-19', 'WSTG-ATHZ-01', 'WSTG-CLNT-04'],
    validation:
      'Proof requirement: a callback or known benign file excerpt tied to one captured request; the vector is never used as an internal port scanner.',
    safety: `${SAFE} Single-request proof against an allowlisted callback; no internal scanning or credential harvesting; stop if metadata exposes secrets.`,
  },
  {
    id: 'exploitation-controlled-proof',
    title: 'Controlled exploitation proof',
    phase: 'exploitation',
    category: 'exploitation',
    tags: ['validation', 'proof', 'rce'],
    objective:
      'Validate a confirmed weakness with the least invasive exploit that still proves business impact.',
    whenToUse:
      'When a candidate weakness is confirmed in analysis and the operator has authorized exploitation for this vector.',
    prerequisites: [
      'Approval for exploitation exists in the current mode',
      'A lab clone or safe rehearsal path was considered',
      'Single-attempt scope and rollback expectations are agreed',
    ],
    steps: [
      'Re-confirm scope, authorization, and current engagement mode.',
      'Choose the smallest proof: arithmetic output, benign read, or one callback.',
      'Rehearse against a lab clone where one exists.',
      'Execute once with full logging of command and timing.',
      'Capture the observable effect and any change created by the test.',
      'Remove test artifacts and record the cleanup.',
    ],
    tools: ['pentest_exec', 'metasploit', 'sqlmap', 'curl', 'pentest_browser'],
    evidenceRequired: [
      'Full command or request and its exit code',
      'Timestamped output or screenshot showing the effect',
      'Before/after state comparison for the affected object',
      'Cleanup statement listing artifacts removed',
    ],
    stopConditions: [
      'Approval is denied or scope is ambiguous',
      'The proof would modify data, add accounts, or restart services',
      'The target becomes unstable or the client asks to stop',
    ],
    attackIds: ['T1190', 'T1059', 'T1203'],
    wstgIds: ['WSTG-INPV-05', 'WSTG-INPV-11', 'WSTG-INPV-12'],
    validation:
      'Proof requirement: the effect must be observable in one captured response or screenshot and reproducible from the stored command; no unverifiable claims.',
    safety: `${SAFE} Safe mode gates exploitation behind operator approval; one attempt per vector; no shells, account creation, or service changes; remove artifacts.`,
  },
  {
    id: 'ad-ticket-and-account-proof',
    title: 'Kerberos and delegation proof',
    phase: 'exploitation',
    category: 'active-directory',
    tags: ['kerberos', 'service-ticket', 'asrep', 'delegation'],
    objective:
      'Validate Kerberos and delegation weaknesses with an authorized low-privilege account and minimal proof.',
    whenToUse:
      'When directory enumeration found candidate service accounts or delegation paths and the client authorized credential-strength testing.',
    prerequisites: [
      'Written authorization for Kerberos testing and offline cracking',
      'Named test accounts and service principal names',
      'Cracking time and wordlist size are bounded',
    ],
    steps: [
      'Confirm designated test accounts, service names, and authorization.',
      'Request one service ticket for a test SPN and note encryption type.',
      'Test offline crackability with a short bounded wordlist against that ticket only.',
      'Check pre-authentication flags and delegation attributes with read-only LDAP queries.',
      'Record ticket metadata and status-level results, never complete ticket material.',
      'Stop at the first confirmed weak secret for the designated test account.',
    ],
    tools: ['impacket', 'hashcat', 'ldapsearch', 'netexec'],
    evidenceRequired: [
      'Ticket request command and redacted metadata',
      'Crack status and encryption type, without the recovered secret',
      'LDAP excerpt for pre-authentication or delegation flags',
      'Authorization reference for the named test accounts',
    ],
    stopConditions: [
      'Cracking would target a real user or production service account',
      'Account lockout is approached',
      'Recovered material would be reused beyond the agreed proof',
    ],
    attackIds: ['T1558', 'T1110', 'T1552'],
    wstgIds: [],
    validation:
      'Proof requirement: show the ticket request and a status-level result for the designated test account; never store recovered plaintext or full ticket material.',
    safety: `${SAFE} Designated test accounts only; stop at the first confirmed secret; never reuse material or change accounts and SPNs.`,
  },
  {
    id: 'privesc-linux-review',
    title: 'Linux privilege escalation review',
    phase: 'privilege-escalation',
    category: 'privilege-escalation',
    tags: ['sudo', 'suid', 'capabilities', 'kernel'],
    objective:
      'Identify local privilege-escalation paths on an authorized Linux foothold and prove one path read-only.',
    whenToUse:
      'After a Linux foothold is confirmed and the engagement authorizes local privilege-escalation testing.',
    prerequisites: [
      'A foothold host and low-privilege session are in scope',
      'Local enumeration and benign proof commands are authorized',
      'A rollback expectation exists for any session created',
    ],
    steps: [
      'Enumerate identity, groups, kernel, and distribution details.',
      'Review sudo rights, SUID/SGID files, and file capabilities.',
      'Inspect cron jobs, writable service paths, and mounted shares read-only.',
      'Prioritize configuration weaknesses over kernel exploits.',
      'Validate one path with a benign command proving elevated context.',
      'Close the session and record exactly what was and was not changed.',
    ],
    tools: ['linpeas.sh', 'pspy', 'linux-exploit-suggester', 'gtfobins', 'bash', 'python3', 'sudo', 'find'],
    evidenceRequired: [
      'Enumeration commands and trimmed output',
      'Misconfigured path with permissions or sudo rule quoted',
      'Elevated proof such as id output or one authorized proof file read',
      'Session cleanup note',
    ],
    stopConditions: [
      'Kernel exploitation carries a crash risk without lab validation',
      'A step would modify system files or disable defenses',
      'Approval is denied or the host becomes unstable',
    ],
    attackIds: ['T1068', 'T1548'],
    wstgIds: [],
    validation:
      'Proof requirement: demonstrate elevated context once and cite the exact misconfiguration; no shell or elevated session is left running.',
    safety: `${SAFE} Read-only validation; no kernel exploits without explicit approval and lab proof; no changes to sudoers, services, or cron.`,
  },
  {
    id: 'privesc-windows-review',
    title: 'Windows privilege escalation review',
    phase: 'privilege-escalation',
    category: 'privilege-escalation',
    tags: ['windows', 'token', 'service', 'uac'],
    objective:
      'Identify Windows local privilege-escalation paths on an authorized host and prove one with read-only evidence.',
    whenToUse:
      'After a Windows foothold is confirmed and local privilege-escalation testing is authorized.',
    prerequisites: [
      'A foothold host and low-privilege session are in scope',
      'Read-only service and token enumeration is authorized',
      'Approval gates for privilege escalation are understood',
    ],
    steps: [
      'Enumerate identity, groups, and token privileges.',
      'Review service permissions, binary paths, and unquoted paths.',
      'Inspect scheduled tasks, startup items, and installed software patch level read-only.',
      'Check for writable directories on privileged paths.',
      'Validate one misconfiguration with a single command proving elevated context.',
      'Record the object and permission, then close the session.',
    ],
    tools: ['winpeas', 'PowerUp', 'SharpUp', 'Seatbelt', 'PrivescCheck', 'certipy', 'powershell', 'netexec', 'impacket', 'smbclient'],
    evidenceRequired: [
      'whoami and token privilege output',
      'Service or task ACL excerpt showing the weakness',
      'Elevated proof command output',
      'Session cleanup note',
    ],
    stopConditions: [
      'A step would stop or reconfigure a service',
      'Endpoint protection alerts and the operator asks to pause',
      'Elevation would require credential theft beyond the agreed proof',
    ],
    attackIds: ['T1068', 'T1548', 'T1134'],
    wstgIds: [],
    validation:
      'Proof requirement: one captured command showing the elevated token or group plus the misconfigured object; no new service or local account.',
    safety: `${SAFE} Never stop services, create accounts, or disable protections; single-host, single-command proof.`,
  },
  {
    id: 'privesc-container-adcs',
    title: 'Container and ADCS privilege paths',
    phase: 'privilege-escalation',
    category: 'privilege-escalation',
    tags: ['docker', 'lxd', 'container', 'adcs', 'certipy'],
    objective:
      'Check container-group escapes and ADCS escalation paths on an authorized host without changing services, accounts, or CA state.',
    whenToUse: 'A low-privilege session has docker/lxd group membership, or ADCS is present in an authorized domain.',
    prerequisites: ['The host and domain are in scope', 'Certificate enrolment and container checks are authorized', 'A disposable test account/object is agreed for any enrolment'],
    steps: [
      'Confirm group membership (docker/lxd) or ADCS role and CA reachability.',
      'Use read-only enumeration: linpeas/PEASS, Certipy find -vulnerable, BloodHound collection.',
      'Rank ESC paths and container escapes by impact and reversibility; discard anything requiring durable access or a service restart.',
      'Validate the least-impact path with one test object; record serial/thumbprint or container ID and cleanup.',
      'Never leave a privileged container, certificate, account, or modified service behind.',
    ],
    tools: ['linpeas.sh', 'certipy', 'bloodhound-python', 'docker', 'lxc'],
    evidenceRequired: ['Group/ACL or CA template/ACL excerpt', 'Read-only command and output', 'Test object identifier/serial and cleanup', 'Before/after privilege state'],
    stopConditions: ['CA database write cannot be cleaned', 'Escape would require host modification or durable access', 'Detection or instability appears'],
    attackIds: ['T1548', 'T1068', 'T1548'],
    wstgIds: [],
    validation: 'Proof requirement: exact group/ACL/template and one reproduced elevated context or issued test certificate; cleanup recorded.',
    safety: `${SAFE} No service restart, durable access, new account, or CA template modification; test objects only.`,
  },
  {
    id: 'shells-listeners',
    title: 'Authorized shell and listener',
    phase: 'exploitation',
    category: 'exploitation',
    tags: ['shell', 'reverse-shell', 'listener', 'stabilization'],
    objective: 'Establish one authorized shell session for proof, register the listener and session, stabilize it, and clean up.',
    whenToUse: 'An exploitation proof requires command execution and the RoE explicitly authorizes a shell.',
    prerequisites: ['Target and listener host are in scope', 'Egress/ingress path and port are authorized', 'Exploitation-category approval is available'],
    steps: [
      'Choose bind vs reverse from the network path; prefer reverse through the authorized egress.',
      'Use a lab/authorized listener bound to an explicit address; never expose a wildcard public listener.',
      'Use the least complex staged/stageless payload that works; record the exact command and hash.',
      'Stabilize the PTY, record the session id/start time, and collect only the minimum proof.',
      'Close the session, stop the listener, remove uploaded artifacts, and record cleanup.',
    ],
    tools: ['msfconsole', 'penelope', 'rlwrap', 'socat', 'nc'],
    evidenceRequired: ['Listener command and binding', 'Payload command/generation record', 'Session transcript excerpt', 'Cleanup confirmation'],
    stopConditions: ['Listener would bind publicly without approval', 'Durable access or lateral movement is requested', 'Session destabilizes the target'],
    attackIds: ['T1059', 'T1071'],
    wstgIds: [],
    validation: 'Proof requirement: one captured command execution plus session metadata; no durable agent or hidden access.',
    safety: `${SAFE} Authorized proof only; no durable access, no propagation, no public wildcard listener, cleanup mandatory.`,
  },
  {
    id: 'shellcode-lab-safety',
    title: 'Shellcode lab validation',
    phase: 'exploitation',
    category: 'exploitation',
    tags: ['shellcode', 'nasm', 'gdb', 'rop'],
    objective: 'Validate custom shellcode in an isolated lab before any authorized target use.',
    whenToUse: 'A proof needs custom shellcode or an encoder/bad-character workaround.',
    prerequisites: ['A disposable lab matching target architecture', 'Exact payload hash and test harness', 'Operator approval for target use'],
    steps: [
      'Write or assemble the minimal payload with nasm and document syscalls/ABI.',
      'Check bad characters, nulls, length and encoder effect; record the hash.',
      'Run it in a disposable lab under gdb/checksec; capture exit and behavior.',
      'Transfer only the verified artifact; never test unverified shellcode on production.',
      'Remove artifacts and document the lab evidence id.',
    ],
    tools: ['nasm', 'gdb', 'checksec', 'ROPgadget', 'pwntools', 'mingw-w64'],
    evidenceRequired: ['Source/assembly and hash', 'Bad-character/length results', 'Lab run output', 'Target approval and cleanup'],
    stopConditions: ['No isolated lab', 'Payload would remain or spread beyond the lab', 'Architecture/ABI mismatch'],
    attackIds: ['T1059'],
    wstgIds: [],
    validation: 'Proof requirement: lab run and artifact hash; production use only after explicit approval.',
    safety: `${SAFE} Lab-only until approved; no durable access, no propagation, no anti-forensics.`,
  },
  {
    id: 'business-logic-web',
    title: 'Web business-logic and workflow testing',
    phase: 'vulnerability-analysis',
    category: 'web',
    tags: ['business-logic', 'workflow', 'race', 'idor', 'payment'],
    objective: 'Test application workflows for authorization, state, quantity, price, race and replay weaknesses rather than only signature-based vulnerabilities.',
    whenToUse: 'The application has multi-step workflows, carts, roles, coupons, approvals, transfers or object identifiers.',
    prerequisites: ['Authenticated test accounts for each role', 'A documented normal workflow and expected invariants', 'Explicit approval for state-changing tests with test data'],
    steps: [
      'Map the workflow and every state transition, role and object identifier.',
      'Replay each step out of order, skip approval, repeat a completed step and swap role/object ids.',
      'Test quantity/price/negative values, coupon reuse, rounding and currency confusion with test data only.',
      'Test race conditions with a small bounded parallel window and verify idempotency.',
      'Compare server-side authorization decisions, not just UI visibility.',
      'Record every request pair and the violated invariant; revert test state.',
    ],
    tools: ['browser', 'apiRequest', 'apiFuzz', 'curl'],
    evidenceRequired: ['Matched request pairs differing only in role/object/quantity', 'Before/after state and invariant violated', 'Test-data boundary and cleanup'],
    stopConditions: ['Real customer data or production money movement would be affected', 'No test accounts/approval', 'Rate or state change could affect other users'],
    attackIds: ['T1078', 'T1190'],
    wstgIds: ['WSTG-BUSL-01', 'WSTG-BUSL-02', 'WSTG-ATHZ-02'],
    validation: 'Proof requirement: a reproducible invariant violation with matched requests and test data, not a UI-only observation.',
    safety: `${SAFE} Use test accounts and test data only; no real money movement, no other tenants, no destructive state.`,
  },
  {
    id: 'anti-automation-verification',
    title: 'Anti-automation and captcha verification',
    phase: 'vulnerability-analysis',
    category: 'validation',
    tags: ['captcha', 'anti-automation', 'login', 'rate-limit', 'evidence'],
    objective: 'Verify a captcha or anti-automation weakness with bounded login/rate tests, screenshots and response evidence.',
    whenToUse: 'A login or public form exposes a captcha, OTP or rate-control claim that may be weak or absent.',
    prerequisites: ['The login/endpoint is in scope and testing is authorized', 'Bounded invalid attempts and lockout monitoring are agreed', 'A test account is supplied when authentication is needed'],
    steps: [
      'Capture the form, captcha and full response with a browser screenshot and request/response evidence.',
      'Run a small bounded invalid-login sequence; measure status, body, timing and lockout after each attempt.',
      'Test captcha reuse, static token, client-only check and omission; do not use stolen credentials.',
      'Compare valid/invalid user responses and check for username enumeration and rate-limit drift.',
      'Record every attempt, evidence id and stopping reason; do not exceed the agreed attempt cap.',
      'Promote only with reproduced evidence; otherwise mark unverified with the exact blocker.',
    ],
    tools: ['browser', 'curl', 'apiRequest', 'apiFuzz'],
    evidenceRequired: ['Screenshot of the form/captcha', 'Request/response pairs and attempt count', 'Timing/lockout observation', 'Evidence ids and stop reason'],
    stopConditions: ['Lockout or account impact would exceed the agreed cap', 'A WAF/rate-limit appears', 'Credentials or customer data would be needed'],
    attackIds: ['T1110'],
    wstgIds: ['WSTG-ATHN-03'],
    validation: 'Proof requirement: reproduced anti-automation bypass with captured request/response and a bounded attempt count; otherwise unverified.',
    safety: `${SAFE} Bounded invalid attempts only; no credential stuffing, no account lockout abuse, no real customer accounts.`,
  },
  {
    id: 'lateral-movement-proof',
    title: 'Lateral movement proof',
    phase: 'lateral-movement',
    category: 'lateral-movement',
    tags: ['smb', 'winrm', 'ssh', 'pivot'],
    objective:
      'Demonstrate one authorized hop between in-scope hosts using existing credentials, without deploying tooling or leaving durable access.',
    whenToUse:
      'When a foothold exists, a second in-scope host is reachable, and the client authorized lateral movement.',
    prerequisites: [
      'Both source and destination hosts are in scope',
      'The credential type and account for the hop are authorized',
      'The single command to prove execution is agreed',
    ],
    steps: [
      'Confirm both hosts, the hop direction, and the authorization reference.',
      'Verify the reachable administrative channel for the destination.',
      'Execute one benign command on the destination with the existing credential.',
      'Capture source, destination, account, and command output together.',
      'Remove any temporary file created by the test.',
      'Confirm no tunnel, agent, or scheduled task remains.',
    ],
    tools: ['netexec', 'smbclient', 'impacket', 'ssh', 'socat'],
    evidenceRequired: [
      'Command with source and destination addresses',
      'Destination-side output proving execution',
      'Credential type and authorization reference',
      'Cleanup and no-durable-access confirmation',
    ],
    stopConditions: [
      'The hop would reach an excluded host or third party',
      'Repeated attempts risk account lockout',
      'The hop requires installing tooling on the target',
    ],
    attackIds: ['T1021', 'T1550'],
    wstgIds: [],
    validation:
      'Proof requirement: a single benign command executed on the destination, bound to the exact source host and credential type; no persistent channel.',
    safety: `${SAFE} One hop and one command; no tool transfer or durable channel; restore any changed state.`,
  },
  {
    id: 'post-exploitation-minimal-impact',
    title: 'Post-exploitation minimal impact',
    phase: 'post-exploitation',
    category: 'post-exploitation',
    tags: ['impact', 'proof', 'data-minimization'],
    objective:
      'Establish the business impact of confirmed access with the minimum necessary proof and no lasting change.',
    whenToUse:
      'After exploitation succeeds and the report needs impact evidence, while data minimization and cleanup are mandatory.',
    prerequisites: [
      'Access is confirmed and post-exploitation is authorized',
      'The single proof object is agreed in writing with the operator',
      'Data types that must not be collected are listed',
    ],
    steps: [
      'Agree the one object or marker that proves impact and nothing more.',
      'Read only that object from the authorized host.',
      'Capture a redacted excerpt and a hash of the source file.',
      'Write down what was deliberately not accessed and why.',
      'Verify no file, account, or configuration change remains.',
      'Attach the proof to the finding and close the phase.',
    ],
    tools: ['bash', 'powershell', 'curl'],
    evidenceRequired: [
      'Redacted excerpt from the agreed proof object',
      'SHA-256 of the source object for integrity',
      'Timestamp and access path',
      'Statement of data deliberately not accessed',
      'Cleanup confirmation',
    ],
    stopConditions: [
      'The only available proof would require customer or personal data',
      'Any action would leave a lasting change on the host',
      'Approval is denied or scope is unclear',
    ],
    attackIds: ['T1005', 'T1083'],
    wstgIds: [],
    validation:
      'Proof requirement: one redacted excerpt plus an explicit statement of what was not accessed; impact is proven by the smallest object that demonstrates it.',
    safety: `${SAFE} Strict data minimization: no bulk copying, encryption, or destructive action; stop if data exceeds the authorized type.`,
  },
  {
    id: 'evidence-integrity-qc',
    title: 'Evidence integrity and QC',
    phase: 'reporting',
    category: 'evidence-qc',
    tags: ['evidence', 'hashing', 'redaction', 'qc'],
    objective:
      'Verify that every finding is backed by immutable, redacted, reproducible evidence before reporting.',
    whenToUse:
      'Before generating any report, and again whenever findings are edited or new evidence is attached.',
    prerequisites: [
      'Evidence vault is populated for the engagement',
      'Findings carry status and severity',
      'Report generation has not yet been finalized',
    ],
    steps: [
      'Inventory evidence IDs, kinds, sizes, and stored hashes.',
      'Check every finding links to at least one evidence item.',
      'Recompute hashes for a sample and compare with the manifest.',
      'Scan excerpts for secrets, tokens, and personal data, then redact.',
      'Confirm reproduction steps match the stored requests.',
      'List gaps and mark unsupported findings unverified before reporting.',
    ],
    tools: ['pentest_evidence_list', 'pentest_evidence_get', 'sha256sum', 'jq'],
    evidenceRequired: [
      'Evidence inventory with hashes',
      'Finding-to-evidence link matrix',
      'Hash verification result',
      'Redaction log and QC checklist',
    ],
    stopConditions: [
      'A high-severity finding has no supporting evidence',
      'A hash mismatch indicates tampering or corruption',
      'Personal data or secrets cannot be redacted safely',
    ],
    attackIds: [],
    wstgIds: [],
    validation:
      'Proof requirement: a hash manifest plus one linked evidence item per finding; unsupported findings are marked unverified and excluded from the executive summary.',
    safety: `${SAFE} Keep the vault immutable, redact before sharing, and never overwrite an original capture.`,
  },
  {
    id: 'reporting-findings-quality',
    title: 'Findings and report quality',
    phase: 'reporting',
    category: 'reporting',
    tags: ['report', 'cvss', 'cwe', 'remediation'],
    objective:
      'Turn verified findings into a defensible report with severity rationale, reproduction, and remediation.',
    whenToUse:
      'Once all phases are closed or skipped and the engagement is ready for its final report set.',
    prerequisites: [
      'Findings are verified and evidence QC has run',
      'CVSS v3.1 vectors and CWE mappings are assigned',
      'The engagement is ready to be closed',
    ],
    steps: [
      'Include only verified or exploited findings, with unverified items listed separately.',
      'Confirm each finding has a CVSS v3.1 vector, CWE, and affected asset.',
      'Write reproduction directly from stored evidence, not from memory.',
      'State impact in business terms and pair it with concrete remediation.',
      'Document limitations, skipped phases, and their reasons.',
      'Generate the final report from stored state and record its path.',
    ],
    tools: ['pentest_report', 'pentest_complete_engagement', 'pentest_graph'],
    evidenceRequired: [
      'Finding-to-evidence map for every reported issue',
      'Severity, CVSS vector, CWE, and remediation table',
      'Limitations and skipped-phase rationale',
      'Draft and final report paths',
    ],
    stopConditions: [
      'A finding has no evidence or no severity rationale',
      'The draft would be presented as the final deliverable',
      'Secrets or personal data remain in report content',
    ],
    attackIds: [],
    wstgIds: [],
    validation:
      'Proof requirement: every reported finding maps to a stored evidence id and a CVSS v3.1 vector; the final report is generated from stored state, not memory.',
    safety: `${SAFE} No speculation or severity inflation; redact secrets and personal data; keep the draft banner until the engagement is closed.`,
  },
  {
    id: 'web-scan-coverage',
    title: 'Web scan coverage profile',
    phase: 'vulnerability-analysis',
    category: 'web',
    tags: ['nuclei', 'nikto', 'whatweb', 'ffuf', 'sqlmap', 'coverage'],
    objective:
      'Execute the full web coverage profile — fingerprint, configuration, template, content, injection and browser checks — at a safe rate with traceable evidence.',
    whenToUse:
      'When web vulnerability analysis starts, when a host or route is added, or when a scan returned partial or zero results and coverage must be proven rather than assumed.',
    prerequisites: [
      'Web hosts, base URLs and exclusions are confirmed in scope',
      'Test accounts exist for every role that will be exercised',
      'Rate, template set and wordlist size are agreed with the operator',
    ],
    steps: [
      'Fingerprint each in-scope host with httpx and whatweb, recording server, framework, CDN/WAF and TLS details before scanning.',
      'Run nikto with configuration and disclosure tuning only, one host at a time, with a pause and timeout so the rate stays bounded.',
      'Run nuclei technology and exposure tags first, then cve/owasp templates at the agreed severity, and preserve the JSONL matches.',
      'Discover content and parameters with ffuf or gobuster using a small category wordlist, status/size filters and a low request rate.',
      'Check mapped parameters with sqlmap level and risk 1 in detection mode only; stop at the first reproducible proof and extract no data.',
      'Replay authenticated and business-critical flows in the browser controller and capture DOM, console and network evidence.',
      'Merge results into an asset-linked coverage table and mark every skipped or unsupported check with its reason.',
      'Rerun failed, partial or zero-result steps with the recorded argv before any coverage claim reaches a finding or the report.',
    ],
    tools: ['httpx', 'whatweb', 'nikto', 'nuclei', 'ffuf', 'gobuster', 'sqlmap', 'pentest_browser'],
    evidenceRequired: [
      'Tool commands with rate, timeout, template set or wordlist identifier',
      'Nuclei JSONL excerpt and host-level request and match counts',
      'Content-discovery results with status, size and filter rationale',
      'Browser screenshot or request/response pair for each verified flow',
      'Coverage table listing skipped checks and reasons',
    ],
    stopConditions: [
      'A template, payload or wordlist would write, delete or brute-force production data',
      'The request rate triggers a block or the application degrades',
      'A discovered route resolves to an excluded host or third party',
    ],
    attackIds: ['T1595', 'T1190'],
    wstgIds: ['WSTG-INFO-02', 'WSTG-CONF-02', 'WSTG-CONF-07', 'WSTG-INPV-05', 'WSTG-INPV-11'],
    validation:
      'Proof requirement: every profile step keeps its exact command, bounded output and a linked request or screenshot; skipped, partial and zero-result steps are recorded as inconclusive, never as clean.',
    safety: `${SAFE} Keep every tool inside the agreed request rate; no denial-of-service templates, destructive sqlmap actions or authenticated testing without issued accounts.`,
  },
  {
    id: 'api-scan-coverage',
    title: 'API scan coverage profile',
    phase: 'vulnerability-analysis',
    category: 'api',
    tags: ['api', 'openapi', 'graphql', 'fuzz', 'coverage'],
    objective:
      'Establish API coverage across specification discovery, authentication, authorization and input handling without extracting customer data.',
    whenToUse:
      'After API discovery, or when a new spec, version, GraphQL endpoint or tenant appears and every documented and undocumented operation needs a test status.',
    prerequisites: [
      'Base URLs, specs and GraphQL endpoints are in the inventory',
      'Test accounts exist for each role and tenant in scope',
      'Test objects can be created without touching customer records',
    ],
    steps: [
      'Load the OpenAPI/Swagger specification and GraphQL introspection result, recording every operation, method and schema field.',
      'Classify authentication requirements and capture one baseline request per role, including an anonymous and an expired-token variant.',
      'Build a role-by-endpoint access matrix and request test objects with a second role and a second tenant.',
      'Fuzz one parameter per context with bounded payloads and compare every probe against the baseline response.',
      'Check mass assignment, schema over-posting, verbose errors, rate-limit behavior and deprecated versions still reachable.',
      'Record coverage counts: endpoints discovered, tested, skipped with reason, and any truncated discovery run.',
      'Rerun a partial discovery or fuzz run with the same payload set before marking its endpoints as covered.',
    ],
    tools: ['pentest_api_discover', 'pentest_api_request', 'pentest_api_fuzz', 'curl', 'jq'],
    evidenceRequired: [
      'Endpoint inventory with spec or introspection source',
      'Role-by-endpoint matrix and the object used for each test',
      'Baseline and probe responses for every authorization or injection candidate',
      'Coverage counts plus truncation and rerun notes',
    ],
    stopConditions: [
      'A test would modify or delete another tenant record',
      'Request or error budgets are exhausted',
      'A tenant boundary breaks and returns real data beyond a minimal redacted sample',
    ],
    attackIds: ['T1190', 'T1078'],
    wstgIds: ['WSTG-APIT-01', 'WSTG-ATHZ-02', 'WSTG-ATHZ-04', 'WSTG-INPV-05'],
    validation:
      'Proof requirement: each API check cites the endpoint, role and a matched request pair; untested endpoints stay listed as gaps, and a fuzz run with no anomalies is not evidence of absence.',
    safety: `${SAFE} Prefer test objects; never modify or delete foreign records; keep fuzz concurrency at three or lower with an explicit request cap.`,
  },
  {
    id: 'network-scan-coverage',
    title: 'Network scan quality',
    phase: 'enumeration',
    category: 'scan-quality',
    tags: ['nmap', 'nse', 'ports', 'rate', 'coverage'],
    objective:
      'Produce a defensible network inventory with bounded discovery, version detection and safe NSE scripts, and prove that the scan completed.',
    whenToUse:
      'When an IP, CIDR or host range is added to scope, or when a previous network scan timed out, was rate-limited or returned an implausibly small result.',
    prerequisites: [
      'Exact addresses and exclusions are confirmed against scope',
      'The scan window and maximum rate are agreed with the operator',
      'Raw-socket capability is available in the toolbox or host fallback',
    ],
    steps: [
      'Confirm the exact address list and exclusions, then run host discovery and a top-ports scan at conservative timing with an explicit maximum rate.',
      'Add service and version detection only on open ports, and record filtered or closed ranges without rescanning them.',
      'Run NSE default and safe categories against discovered services; never use intrusive, brute or exploit categories.',
      'Add a bounded UDP top-ports pass only when UDP services are in scope and the rate is agreed.',
      'Repeat the scan once for every timed-out, partial or crashed run and compare the open-port sets before accepting the inventory.',
      'Map each open port to an asset and service with banner or version evidence and the command that produced it.',
      'Record the profile, rate, duration and exclusions check, then list ranges that remain incomplete with the reason.',
    ],
    tools: ['nmap', 'masscan', 'naabu', 'httpx', 'dig'],
    evidenceRequired: [
      'Address list, exclusions check and scan command with timing flags',
      'Port and service table with state, version and timestamp',
      'NSE output limited to default and safe categories',
      'Rerun comparison for timed-out, filtered or partial ranges',
    ],
    stopConditions: [
      'The scan would cross an excluded range or third-party address',
      'Service instability, saturation or an IPS block is observed',
      'The client or operator asks for a pause',
    ],
    attackIds: ['T1046', 'T1595'],
    wstgIds: ['WSTG-INFO-02', 'WSTG-CONF-01'],
    validation:
      'Proof requirement: every open port resolves to stored scan output and an in-scope address; runs that timed out or were throttled stay partial until a completed rerun proves otherwise.',
    safety: `${SAFE} Scan only listed addresses at the agreed rate; no evasion, spoofing or intrusive NSE categories, and filtered is never reported as closed.`,
  },
  {
    id: 'second-opinion-verifier',
    title: 'Second-opinion verifier',
    phase: 'vulnerability-analysis',
    category: 'validation',
    tags: ['validation', 'false-positive', 'reproduce', 'cvss', 'cwe'],
    objective:
      'Independently re-derive each candidate finding from raw evidence, reproduce it, test alternative explanations and set a verdict.',
    whenToUse:
      'For every candidate that would be reported at medium severity or above, and whenever a scanner, template or first analyst claims a vulnerability.',
    prerequisites: [
      'The original tool run, request and response are stored with an evidence id',
      'Scope and the authorized role for reproduction are known',
      'Exploit-DB, Metasploit and NVD references are reachable or mirrored',
    ],
    steps: [
      'Restate the claim as a testable statement: affected asset, input, expected behavior and claimed impact.',
      'Read the original request, response and tool run; discard any candidate whose raw evidence is missing or truncated.',
      'Reproduce with a fresh request or command from the same role and scope, and keep the baseline response beside it.',
      'Test benign explanations: default page, cached content, WAF block, reflected error, or a different host behind the same address.',
      'Search Exploit-DB, Metasploit and NVD/KEV for the exact product and version to judge exploitability, not to assume it.',
      'Assign CVSS v3.1, CWE and OWASP/WSTG mapping, then state verification status, exploitability, exploit attempt result and confidence.',
      'Return false positives with the disproof, and mark duplicate or chain-related candidates explicitly.',
    ],
    tools: ['searchsploit', 'msfconsole', 'nuclei', 'curl', 'pentest_verify'],
    evidenceRequired: [
      'Original evidence id plus the fresh reproduction pair',
      'Baseline difference that isolates the vulnerability',
      'Exploit-DB, Metasploit or NVD reference with product and version checked',
      'CVSS v3.1 vector, CWE, OWASP/WSTG mapping and final verdict',
    ],
    stopConditions: [
      'Reproduction would need data modification, a customer record or a real user session',
      'The target does not answer or the role cannot be issued',
      'A false-positive verdict would hide a real issue rather than explain it',
    ],
    attackIds: ['T1190'],
    wstgIds: ['WSTG-INPV-05'],
    validation:
      'Proof requirement: a verdict cites the original evidence, a fresh reproduction and an alternative-explanation check; a scanner alert alone never becomes a verified finding.',
    safety: `${SAFE} Reproduce with issued accounts and read-only payloads; never store valid secrets, and never upgrade severity to justify a report.`,
  },
  {
    id: 'exploit-search-and-chaining',
    title: 'Exploit search and chaining',
    phase: 'exploitation',
    category: 'validation',
    tags: ['exploit-db', 'searchsploit', 'metasploit', 'nvd', 'chain'],
    objective:
      'Match confirmed weaknesses to public exploit paths, judge exploitability, and validate a chain one link at a time instead of assuming proximity.',
    whenToUse:
      'After the second-opinion verifier confirms a weakness, and before any exploitation attempt is recorded or a related finding is promoted.',
    prerequisites: [
      'The vulnerability, product, version and build are confirmed from stored evidence',
      'Exploitation and the target vector are authorized for the current mode',
      'A lab clone or safe rehearsal path was considered',
    ],
    steps: [
      'Extract the exact product, version, build and configuration from validated evidence; never search from a banner alone.',
      'Search Exploit-DB with searchsploit, Metasploit modules and NVD/KEV, recording whether a usable path exists and what it requires.',
      'Classify exploitability: unproven, theoretical with an unverified public proof, confirmed by lab reproduction, or exploited on the authorized target.',
      'Map chained candidates where one weakness reveals credentials, a token, a route or a second service, and list each prerequisite edge.',
      'Order the chain by least risk and validate one link at a time; a link is confirmed only by an observed effect.',
      'Record every attempt as not-attempted, blocked, failed or confirmed, with the exact command and output.',
      'Stop when a link needs destructive action, out-of-scope reach or approval that is not present.',
    ],
    tools: ['searchsploit', 'msfconsole', 'nuclei', 'curl', 'pentest_verify'],
    evidenceRequired: [
      'Search hits with source and an exact product/version match',
      'Chain diagram or edge list with every prerequisite',
      'Lab or target reproduction for each confirmed link',
      'Attempt status, command and output per link',
    ],
    stopConditions: [
      'A public exploit would modify, delete or encrypt data',
      'A chain link reaches an excluded host or third party',
      'Exploitation approval is absent or the target becomes unstable',
    ],
    attackIds: ['T1203', 'T1190', 'T1068'],
    wstgIds: [],
    validation:
      'Proof requirement: exploitability and each chain edge cite a reproduced effect or an explicit unverified proof reference; a chain is never reported as proven because its parts look compatible.',
    safety: `${SAFE} Search before attempting, prefer lab rehearsal, one link at a time, and stop at the first proof that demonstrates impact without lasting change.`,
  },
  {
    id: 'scan-rerun-quality-gate',
    title: 'Scan result quality gate',
    phase: 'vulnerability-analysis',
    category: 'scan-quality',
    tags: ['rerun', 'timeout', 'wordlist', 'zero-result', 'quality'],
    objective:
      'Classify every scan as full, partial, crashed, timed out, missing a wordlist or zero-result, and rerun before treating it as coverage.',
    whenToUse:
      'Immediately after any nuclei, nikto, nmap, ffuf, gobuster, sqlmap or API discovery run, and before its result informs a finding or the report.',
    prerequisites: [
      'The exact argv, exit code and stderr were captured with the run',
      'The template, wordlist or payload path is recorded and resolvable',
      'A rerun budget and alternate tool are available',
    ],
    steps: [
      'Classify the run from exit code, stderr, parsed output count, duration and whether the wordlist or template path resolved.',
      'Treat timeout, crash, HTTP 4xx/5xx saturation, missing wordlist and zero parsed results as inconclusive, never clean.',
      'Rerun the exact recorded argv once, keep the second output, and note whether the result reproduced.',
      'If the run failed for configuration reasons, switch tool, template set or wordlist size and record why.',
      'Validate completeness against the expected host, endpoint or parameter count and list what was not covered.',
      'Attach the rerun command, exit code and parsed counts to the coverage evidence before promoting any finding.',
    ],
    tools: ['nuclei', 'nikto', 'nmap', 'ffuf', 'gobuster', 'sqlmap'],
    evidenceRequired: [
      'First and rerun argv with exit codes and stderr excerpt',
      'Parsed result counts compared with raw output lines',
      'Wordlist, template and payload identifiers with resolved paths',
      'Coverage gap list and alternate-tool rationale',
    ],
    stopConditions: [
      'A rerun would repeat a destructive or rate-violating action',
      'The target is unstable or blocked for the rest of the window',
      'The same failure persists after the agreed alternate tool',
    ],
    attackIds: ['T1595'],
    wstgIds: ['WSTG-CONF-01'],
    validation:
      'Proof requirement: a scan counts as coverage only with a full exit, parsed results and a rerun record; partial, crashed, timed-out and zero-result runs are labelled incomplete.',
    safety: `${SAFE} Reruns keep the same rate and scope; no retry storms, no rate escalation, and an unresolved failure is reported as a coverage gap.`,
  },
];

/** Resolve a phase spelling to a canonical phase id, or '' when unknown. */
function normalizePhase(value) {
  if (typeof value !== 'string') return '';
  const key = value.trim().toLowerCase().replace(/[\s_]+/g, '-');
  if (PHASE_ALIASES[key]) return PHASE_ALIASES[key];
  const plain = key.replace(/-/g, '');
  return PHASE_ALIASES[plain] || '';
}

/** Copy a skill so callers cannot mutate the registry. */
function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

/** Freeze the registry deeply; data is static for the process lifetime. */
function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Object.keys(value)) deepFreeze(value[key]);
  }
  return value;
}

deepFreeze(SKILLS);
deepFreeze(SCAN_PROFILES);

const SKILL_INDEX = new Map(SKILLS.map((skill) => [skill.id, skill]));

/** Weakly ranked phase for a filter; invalid values produce no matches. */
function phaseFilter(value) {
  if (value === undefined || value === null || value === '') return '';
  return normalizePhase(value);
}

/** Tokenize a free-text query, bounded so a long query stays cheap. */
function queryTokens(value) {
  if (typeof value !== 'string') return [];
  return value
    .toLowerCase()
    .split(/[^a-z0-9-]+/)
    .filter(Boolean)
    .slice(0, MAX_QUERY_TOKENS);
}

/** Lowercased searchable text for one skill, including steps and tools. */
function searchText(skill) {
  return [
    skill.id,
    skill.title,
    skill.phase,
    skill.category,
    skill.objective,
    skill.whenToUse,
    ...skill.tags,
    ...skill.tools,
    ...skill.steps,
  ]
    .join(' ')
    .toLowerCase();
}

/** Clip text to a bounded length for compact descriptors. */
function clip(value, limit) {
  const text = String(value ?? '');
  return text.length <= limit ? text : `${text.slice(0, limit - 1).trimEnd()}…`;
}

/** Compact descriptor returned by list() and recommend(). */
function descriptor(skill) {
  return {
    id: skill.id,
    title: skill.title,
    phase: skill.phase,
    category: skill.category,
    objective: clip(skill.objective, 200),
    tags: [...skill.tags],
    attackIds: [...skill.attackIds],
    wstgIds: [...skill.wstgIds],
    validation: clip(skill.validation, 220),
  };
}

/** Stable ordering: phase order, then category, then id. */
function compareSkills(a, b) {
  const phase = (PHASE_INDEX.get(a.phase) ?? 99) - (PHASE_INDEX.get(b.phase) ?? 99);
  if (phase !== 0) return phase;
  if (a.category !== b.category) return a.category < b.category ? -1 : 1;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/**
 * List compact skill descriptors.
 *
 * @param {{phase?: string, category?: string, tag?: string, query?: string, limit?: number}} [filters]
 */
function list(filters) {
  const input = filters && typeof filters === 'object' ? filters : {};

  let phase = '';
  if (input.phase !== undefined && input.phase !== null && input.phase !== '') {
    phase = phaseFilter(input.phase);
    if (!phase) return [];
  }

  let category = '';
  if (input.category !== undefined && input.category !== null && input.category !== '') {
    category = String(input.category).trim().toLowerCase();
    if (!SKILL_CATEGORIES.includes(category)) return [];
  }

  const tag = typeof input.tag === 'string' && input.tag.trim()
    ? input.tag.trim().toLowerCase()
    : '';
  const tokens = queryTokens(input.query);

  let items = SKILLS;
  if (phase) items = items.filter((skill) => skill.phase === phase);
  if (category) items = items.filter((skill) => skill.category === category);
  if (tag) items = items.filter((skill) => skill.tags.some((entry) => entry.toLowerCase() === tag));
  if (tokens.length) {
    items = items.filter((skill) => {
      const haystack = searchText(skill);
      return tokens.every((token) => haystack.includes(token));
    });
  }

  items = [...items].sort(compareSkills);

  const requested = Number(input.limit);
  const limit = Number.isFinite(requested) && requested >= 1
    ? Math.min(Math.floor(requested), MAX_LIST_LIMIT)
    : DEFAULT_LIST_LIMIT;

  return items.slice(0, limit).map(descriptor);
}

/** Return a full copy of one skill by id, or undefined when unknown. */
function get(id) {
  if (typeof id !== 'string') return undefined;
  const skill = SKILL_INDEX.get(id.trim().toLowerCase());
  return skill ? clone(skill) : undefined;
}

/**
 * Return a copy of the scan coverage profile for an asset type.
 * Accepts ids and common aliases (`ad`, `active-directory`, `cidr`, `s3`, ...).
 */
function coverage(assetType) {
  if (typeof assetType !== 'string') return undefined;
  const key = assetType.trim().toLowerCase().replace(/[\s_]+/g, '-');
  if (!key) return undefined;
  const id = SCAN_PROFILE_ALIASES[key] || key;
  const profile = SCAN_PROFILE_INDEX.get(id);
  return profile ? clone(profile) : undefined;
}

/** Current phase from a stored engagement state or engine snapshot. */
function currentPhaseOf(state) {
  if (!state || typeof state !== 'object') return 'recon';

  const phases = Array.isArray(state.phases) ? state.phases : [];
  const running = phases.find((entry) => entry && entry.status === 'running');
  if (running) {
    const id = normalizePhase(running.id ?? running.phase);
    if (id) return id;
  }

  if (state.nextPhase && typeof state.nextPhase === 'object') {
    const id = normalizePhase(state.nextPhase.id);
    if (id) return id;
  }

  const explicit = normalizePhase(state.phase ?? state.currentPhase);
  if (explicit) return explicit;

  if (state.engagement && state.engagement.status === 'completed') return 'reporting';

  const touched = phases
    .map((entry) => (entry ? normalizePhase(entry.id ?? entry.phase) : ''))
    .filter((id) => id && id !== 'pre-engagement');
  if (touched.length) return touched[touched.length - 1];

  return 'recon';
}

/** Phase used for ranking: pre-engagement has no skills, so start at recon. */
function rankingPhase(phase) {
  return phase === 'pre-engagement' ? 'recon' : phase;
}

/** Collect bounded lowercase hint text from scope, assets, API, and OSINT. */
function hintsOf(state) {
  const parts = [];
  const push = (value) => {
    if (typeof value === 'string' && value.trim()) parts.push(value.toLowerCase());
  };

  const assets = Array.isArray(state.assets)
    ? state.assets
    : Array.isArray(state.nodes)
      ? state.nodes.filter((node) => node && node.type === 'asset')
      : [];
  for (const asset of assets.slice(0, MAX_HINT_ASSETS)) {
    if (!asset || typeof asset !== 'object') continue;
    push(asset.kind);
    push(asset.value);
    push(asset.title);
    push(asset.service);
    push(asset.technology);
  }

  const scope = state.engagement && typeof state.engagement === 'object'
    ? state.engagement.scope
    : null;
  if (scope && typeof scope === 'object') {
    for (const key of ['targets', 'domains', 'cidrs']) {
      for (const item of Array.isArray(scope[key]) ? scope[key].slice(0, MAX_HINT_ASSETS) : []) {
        push(String(item));
      }
    }
  }

  const api = state.api;
  if (api && typeof api === 'object') {
    push(api.baseUrl);
    for (const endpoint of Array.isArray(api.endpoints) ? api.endpoints.slice(0, MAX_HINT_ASSETS) : []) {
      push(endpoint && typeof endpoint === 'object' ? endpoint.url ?? endpoint.path : endpoint);
    }
  }

  for (const service of Array.isArray(state.osint?.services) ? state.osint.services.slice(0, 20) : []) {
    push(service && typeof service === 'object' ? service.id ?? service.name : service);
  }

  return parts.join(' ').slice(0, 20000);
}

/** Category boosts derived from observed assets and findings. */
function hintBoosts(hints) {
  const boosts = new Map();
  const add = (category, weight) => boosts.set(category, (boosts.get(category) ?? 0) + weight);

  if (/\b(active directory|ldap|kerberos|domain controller|smb|winrm)\b/.test(hints)) {
    add('active-directory', 18);
  }
  if (/\b(cloud|aws|azure|gcp|s3|bucket|storage)\b/.test(hints)) add('cloud', 18);
  if (/\b(api|graphql|openapi|swagger|rest|endpoint)\b/.test(hints)) {
    add('api', 16);
    add('scan-quality', 10);
  }
  if (/\b(web|http|https|www|portal|login)\b/.test(hints)) {
    add('web', 10);
    add('scan-quality', 8);
  }
  if (/\b(osint|breach|leak|exposure)\b/.test(hints)) add('osint', 10);
  return boosts;
}

/**
 * Rank 3-8 skills for the engagement's current phase, asset hints, and
 * finding/evidence state. Pure and deterministic: identical input produces an
 * identical array.
 *
 * @param {object} [state] stored engagement state or engine snapshot
 */
function recommend(state) {
  const input = state && typeof state === 'object' ? state : {};
  const phase = rankingPhase(currentPhaseOf(input));
  const phaseOrder = PHASE_INDEX.get(phase) ?? 0;
  const hints = hintsOf(input);
  const boosts = hintBoosts(hints);
  const findings = Array.isArray(input.findings)
    ? input.findings.length
    : Array.isArray(input.nodes)
      ? input.nodes.filter((node) => node && node.type === 'finding').length
      : 0;
  const evidence = Number(input.evidence && input.evidence.count) || 0;

  if (findings > 0) {
    boosts.set('evidence-qc', (boosts.get('evidence-qc') ?? 0) + 20);
    boosts.set('reporting', (boosts.get('reporting') ?? 0) + 12);
    boosts.set('exploitation', (boosts.get('exploitation') ?? 0) + 6);
    boosts.set('validation', (boosts.get('validation') ?? 0) + 10);
  }
  if (evidence > 0) {
    boosts.set('evidence-qc', (boosts.get('evidence-qc') ?? 0) + 10);
    boosts.set('reporting', (boosts.get('reporting') ?? 0) + 6);
  }

  const ranked = SKILLS.map((skill) => {
    const order = PHASE_INDEX.get(skill.phase) ?? 0;
    const distance = order - phaseOrder;
    const reasons = [];

    let score = 0;
    if (distance === 0) {
      score += 100;
      reasons.push(`phase:${phase}`);
    } else if (distance < 0) {
      // Earlier phases stay useful for re-verification, but never outrank the
      // active phase.
      score += Math.max(2, 30 + distance * 4);
      reasons.push('phase:earlier');
    } else {
      score += Math.max(0, 18 - distance * 4);
      reasons.push('phase:later');
    }

    const boost = boosts.get(skill.category) ?? 0;
    if (boost) {
      score += boost;
      reasons.push(`asset:${skill.category}`);
    }
    if (findings > 0 && skill.category === 'reporting') reasons.push('findings:present');
    if (findings === 0 && skill.phase === 'vulnerability-analysis') {
      score += 4;
      reasons.push('findings:none');
    }
    if (evidence > 0 && skill.category === 'evidence-qc') reasons.push('evidence:present');

    return { skill, score, reason: reasons.join(',') };
  });

  ranked.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    const byPhase = compareSkills(a.skill, b.skill);
    if (byPhase !== 0) return byPhase;
    return a.skill.id < b.skill.id ? -1 : a.skill.id > b.skill.id ? 1 : 0;
  });

  return ranked.slice(0, MAX_RECOMMEND).map((entry) => ({
    ...descriptor(entry.skill),
    score: Math.max(0, Math.round(entry.score)),
    reason: clip(entry.reason, 120),
  }));
}

/**
 * Create the skills API. The registry is static and frozen; every returned
 * object is a copy, so callers cannot corrupt later results.
 */
export function createSkills() {
  return {
    /** Compact descriptors, filtered and capped deterministically. */
    list,
    /** Full skill copy by id, or undefined. */
    get,
    /** Scan coverage profile for an asset type, or undefined. */
    coverage,
    /** Ranked 3-8 skills for a stored engagement state. */
    recommend,
  };
}

export default createSkills;

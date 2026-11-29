/* ------------------------------------------------------------------------- *
 * Red Team sidebar — core runtime: dictionaries, API, hooks, primitives, CSS.
 * Concatenated into the plugin's client factory by scripts/build-client.mjs.
 * ------------------------------------------------------------------------- */

var RT = {
  React: React,
  h: React.createElement,
  components: {},
  icons: {},
  dicts: { en: {}, ru: {} },
  lang: 'en',
}

/* ------------------------------- dictionaries ----------------------------- */

RT.dicts.en = {
  'app.title': 'Red Team',
  'app.subtitle': 'PTES engagement control panel',
  'error.boundaryTitle': 'This tab failed to render',
  'error.boundaryBody': 'The rest of the panel is still running and your engagement data is unchanged. Retry this tab or switch to another one.',
  'common.close': 'Close',
  'common.cancel': 'Cancel',
  'common.save': 'Save',
  'common.refresh': 'Refresh',
  'common.loading': 'Loading…',
  'common.error': 'Error',
  'common.retry': 'Retry',
  'common.none': 'None',
  'common.copy': 'Copy',
  'common.copied': 'Copied',
  'common.search': 'Search',
  'common.all': 'All',
  'common.details': 'Details',
  'common.download': 'Download',
  'common.unknown': 'unknown',
  'common.yes': 'Yes',
  'common.no': 'No',
  'common.add': 'Add',
  'common.ok': 'OK',
  'common.seconds': '{n}s',
  'status.mode.default': 'DEFAULT',
  'status.mode.safe': 'SAFE',
  'status.progress': 'Progress',
  'status.session': 'Session',
  'status.engagement': 'Engagement',
  'status.draft': 'Draft',
  'status.active': 'Active',
  'status.paused': 'Paused',
  'status.closed': 'Closed',
  'status.noEngagement': 'No engagement yet. Start one from chat with a pentest_* tool, or create it here.',
  'status.roe': 'Rules of Engagement',
  'status.roeOk': 'RoE accepted',
  'status.roeMissing': 'RoE not accepted',
  'status.start': 'Start engagement',
  'status.scope': 'Scope',
  'status.lang': 'Language',
  'status.approvals': '{n} pending approval(s)',
  'status.approvalsShort': 'Approvals',
  'toolbar.label': 'Panel actions',
  'toolbar.more': 'More actions',
  'toolbar.moreShort': 'More',
  'tools.curatedCount': 'curated tools installed',
  'tools.containerRequired': 'Requires the Kali container',
  'tools.dockerError': 'Docker error detail',
  'tools.retryDocker': 'Retry Docker',
  'wordlists.linesShown': 'lines shown',
  'osint.keyHelp': 'Keys are stored in the Host credential store and never returned to this page. Free services work without a key.',
  'osint.all': 'All',
  'osint.darkweb': 'Dark web',
  'osint.leak': 'Leak / breach',
  'osint.legalWarning': 'Leak and dark-web lookups are explicit, budgeted, audited and require authorization. Never store plaintext credentials.',
  'approval.queue': 'Request {index} of {total}',
  'approval.inScope': 'In scope',
  'approval.scopeYes': 'yes',
  'approval.scopeNo': 'no — not in the accepted scope',
  'approval.scopeUnknown': 'unknown (scope has no matching entry)',
  'approval.phaseWarn': 'Click again to allow every remaining gated action of this category in this phase.',
  'findings.count': '{n} finding(s)',
  'findings.filter': 'Severity filter',
  'findings.status.unverified': 'unverified',
  'findings.status.verified': 'verified',
  'findings.status.exploited': 'exploited',
  'findings.status.reported': 'reported',
  'audit.rows': '{n} records',
  'status.targets': 'targets',
  'status.cidrs': 'CIDRs',
  'status.domains': 'domains',
  'status.runtime': 'Runtime',
  'status.degraded': 'degraded host fallback',
  'status.dockerUnavailable': 'Docker unavailable',
  'status.rescan': 'Rescan tools',
  'evidence.title': 'Evidence',
  'evidence.subtitle': 'Hash-stamped proofs: screenshots, HTTP exchanges, tool output and notes.',
  'evidence.count': '{n} items',
  'evidence.bytes': '{size}',
  'evidence.filterAll': 'All',
  'evidence.screenshots': 'Screenshots',
  'evidence.http': 'HTTP',
  'evidence.tool': 'Tool output',
  'evidence.json': 'Data',
  'evidence.notes': 'Notes',
  'evidence.empty': 'No evidence collected yet.',
  'evidence.emptyHint': 'Screenshots, API responses, tool output and assessments are captured automatically; the agent can add notes with pentest_evidence_add.',
  'evidence.sha': 'SHA-256',
  'evidence.target': 'Target',
  'evidence.linked': 'Linked finding',
  'evidence.download': 'Download',
  'evidence.package': 'Download evidence package',
  'evidence.packaging': 'Packaging…',
  'evidence.addNote': 'Add note',
  'evidence.noteTitle': 'Evidence note',
  'evidence.noteText': 'What was observed and why it matters',
  'evidence.save': 'Save evidence',
  'evidence.saved': 'Evidence saved.',
  'evidence.kind': 'Kind',
  'evidence.size': 'Size',
  'evidence.collected': 'Collected',
  'evidence.open': 'Open',
  'evidence.copyHash': 'Copy hash',
  'evidence.copied': 'Copied',
  'evidence.sensitive': 'Sensitive',
  'evidence.redacted': 'Redacted',
  'evidence.noPreview': 'No inline preview.',
  'evidence.none': 'not linked',
  'evidence.selectFinding': 'Link to a finding (optional)',
  'evidence.link': 'Link to finding',
  'evidence.linkedOk': 'Evidence linked.',
  'evidence.packageReady': 'Evidence package ready.',
  'evidence.filterEmpty': 'No evidence of this kind.',
  'api.title': 'API test',
  'api.discovery': 'Discovery',
  'api.subtitle': 'Discovery, schema inventory and controlled API fuzzing.',
  'api.baseUrl': 'Base URL',
  'api.discover': 'Discover endpoints',
  'api.discovering': 'Discovering…',
  'api.endpoints': 'Endpoints',
  'api.spec': 'OpenAPI',
  'api.graphql': 'GraphQL',
  'api.source': 'Source',
  'api.method': 'Method',
  'api.path': 'Path',
  'api.status': 'Status',
  'api.auth': 'Auth',
  'api.params': 'Params',
  'api.requests': 'Requests',
  'api.anomalies': 'Anomalies',
  'api.lastFuzz': 'Last fuzz run',
  'api.noEndpoints': 'No API inventory yet. Start a discovery with an in-scope base URL, or let the agent call pentest_api_discover.',
  'api.scopeNote': 'Discovery and fuzzing stay within the accepted engagement scope and require Rules of Engagement.',
  'api.fuzzNote': 'Fuzzing is rate-limited and bounded; use pentest_api_fuzz for payload runs.',
  'api.found': '{n} endpoints discovered',
  'api.none': 'not found',
  'api.updated': 'Updated',
  'api.copy': 'Copy URL',
  'api.copied': 'URL copied',
  'api.badgeSpec': 'spec',
  'api.badgeObserved': 'observed',
  'api.badgeWord': 'probe',
  'api.badgeScript': 'script',
  'api.emptyGraphql': 'introspection unavailable',
  'browser.title': 'Web test',
  'browser.subtitle': 'Chromium sessions driven by the agent, under the engagement scope.',
  'browser.available': 'Browser ready',
  'browser.unavailable': 'Browser unavailable',
  'browser.noSessions': 'No browser session yet. Ask the agent to start one with pentest_browser (action "launch").',
  'browser.session': 'Session',
  'browser.url': 'URL',
  'browser.lastAction': 'Last action',
  'browser.screenshots': 'Screenshots',
  'browser.network': 'Requests',
  'browser.console': 'Console',
  'browser.close': 'Close session',
  'browser.refresh': 'Refresh',
  'browser.scopeNote': 'Navigation is restricted to the accepted engagement scope; blocked attempts are logged.',
  'browser.latestShot': 'Latest screenshot',
  'browser.startedByAgent': 'Started by the agent',
  'browser.active': 'active',
  'browser.cookies': 'Cookies',
  'browser.storage': 'Storage keys',
  'browser.noShot': 'No screenshot yet.',
  'status.browser': 'Web test',
  'status.audit': 'Audit log',
  'status.tools': 'Tool manager',
  'status.wordlists': 'Wordlists',
  'status.osint': 'OSINT',
  'status.settings': 'Scope & RoE',
  'tab.flow': 'Flow',
  'tab.activity': 'Activity',
  'tab.findings': 'Findings',
  'tab.assets': 'Assets',
  'tab.osint': 'OSINT',
  'tab.report': 'Report',
  'tab.team': 'Team',
  'tab.audit': 'Audit',
  'tabs.label': 'Workbench sections',
  'phase.title': 'Phases',
  'phase.pre-engagement': 'Pre-engagement',
  'phase.recon': 'Recon',
  'phase.enumeration': 'Enumeration',
  'phase.vulnerability-analysis': 'Vulnerability analysis',
  'phase.exploitation': 'Exploitation',
  'phase.privilege-escalation': 'Privilege escalation',
  'phase.lateral-movement': 'Lateral movement',
  'phase.post-exploitation': 'Post-exploitation',
  'phase.reporting': 'Reporting',
  'phase.status.pending': 'pending',
  'phase.status.running': 'running',
  'phase.status.done': 'done',
  'phase.status.blocked': 'blocked',
  'phase.status.skipped': 'skipped',
  'phase.tools': 'Tools',
  'phase.workers': 'Workers',
  'phase.note': 'Note',
  'phase.advance': 'Advance',
  'phase.setRunning': 'Set running',
  'phase.setDone': 'Set done',
  'phase.block': 'Block',
  'phase.skip': 'Skip',
  'phase.skipTitle': 'Skip or block phase',
  'phase.skipReason': 'Reason',
  'phase.skipPlaceholder': 'Why is this phase skipped or blocked? This reason is kept as a stated limitation.',
  'phase.skipHint': 'A skipped or blocked phase is recorded as a limitation in the final report. The reason is required and audited.',
  'phase.skipRequired': 'A reason is required to skip or block a phase.',
  'phase.skipConfirm': 'Confirm',
  'phase.skipSaving': 'Saving…',
  'phase.clearFilter': 'Show all phases',
  'severity.critical': 'critical',
  'severity.high': 'high',
  'severity.medium': 'medium',
  'severity.low': 'low',
  'severity.info': 'info',
  'nodeStatus.open': 'open',
  'nodeStatus.observed': 'observed',
  'nodeStatus.discovered': 'discovered',
  'nodeStatus.ok': 'ok',
  'nodeStatus.verified': 'verified',
  'nodeStatus.reported': 'reported',
  'nodeStatus.running': 'running',
  'nodeStatus.failed': 'failed',
  'nodeStatus.denied': 'denied',
  'nodeStatus.blocked': 'blocked',
  'nodeStatus.unverified': 'unverified',
  'nodeStatus.exploited': 'exploited',
  'nodeStatus.skipped': 'skipped',
  'flow.open': 'Open',
  'flow.title': 'Engagement flow',
  'flow.empty': 'The graph is empty',
  'flow.emptyHint': 'Goals, intents, facts, findings and assets appear here as the engagement runs.',
  'flow.fit': 'Fit',
  'flow.fitHint': 'Fit the whole graph, including every column',
  'flow.fitAll': 'Fit all',
  'flow.fitAllHint': 'Zoom out so every column is visible at once',
  'flow.offscreen': '\u2192 {n} more columns',
  'flow.offscreenOne': '\u2192 1 more column',
  'flow.offscreenHint': 'Fit all columns to reveal the rest of the graph',
  'flow.zoomIn': 'Zoom in',
  'flow.zoomOut': 'Zoom out',
  'flow.legend': 'Legend',
  'flow.links': '{n} links',
  'flow.confidence': 'Confidence',
  'flow.sectionEmpty': 'No {type} in this graph yet',
  'flow.stack': 'stacked',
  'flow.stackHint': 'Stacked layout keeps every card readable in a narrow pane',
  'flow.stackFitHint': 'Reset the stacked zoom and return to the first section',
  'flow.more': '+{n} more nodes not drawn',
  'flow.filtered': 'Filtered by phase',
  'flow.node.goal': 'Goal',
  'flow.node.intent': 'Intent',
  'flow.node.fact': 'Fact',
  'flow.node.finding': 'Finding',
  'flow.node.asset': 'Asset',
  'flow.edge.spawns': 'spawns',
  'flow.edge.yields': 'yields',
  'flow.edge.derived_from': 'derived from',
  'flow.edge.proves': 'proves',
  'flow.edge.parent': 'parent',
  'inspector.title': 'Inspector',
  'inspector.status': 'Status',
  'inspector.phase': 'Phase',
  'inspector.confidence': 'Confidence',
  'inspector.asset': 'Asset',
  'inspector.created': 'Created',
  'inspector.toolRun': 'Tool run',
  'inspector.command': 'Command',
  'inspector.exit': 'Exit code',
  'inspector.output': 'Output',
  'inspector.meta': 'Raw metadata',
  'inspector.connections': 'Connections',
  'inspector.close': 'Close inspector',
  'inspector.empty': 'Select a node to inspect it.',
  'activity.title': 'Tool activity',
  'activity.empty': 'No tool calls yet.',
  'activity.emptyHint': 'Tool calls recorded by the agent appear here with their output and runtime.',
  'activity.clearFilters': 'Clear filters',
  'activity.filter.phase': 'Phase',
  'activity.filter.tool': 'Tool',
  'activity.filter.worker': 'Worker',
  'activity.exit': 'exit',
  'activity.duration': 'duration',
  'activity.stdout': 'stdout',
  'activity.stderr': 'stderr',
  'activity.kill': 'Kill',
  'activity.killConfirm': 'Kill this process? The run is recorded as killed in the audit trail.',
  'activity.expand': 'Show output',
  'activity.collapse': 'Hide output',
  'activity.runtime': 'runtime',
  'activity.approval': 'approval',
  'activity.status.running': 'running',
  'activity.status.ok': 'ok',
  'activity.status.failed': 'failed',
  'activity.status.blocked': 'blocked',
  'activity.status.denied': 'denied',
  'activity.status.killed': 'killed',
  'activity.status.timeout': 'timeout',
  'activity.status.pending': 'pending',
  'activity.truncated': 'output truncated',
  'findings.title': 'Findings',
  'findings.empty': 'No findings recorded.',
  'findings.emptyHint': 'Findings appear here as the agent records and verifies them.',
  'findings.filterEmpty': 'No findings with this severity.',
  'findings.showAll': 'Show all severities',
  'findings.severity': 'Severity',
  'findings.name': 'Finding',
  'findings.asset': 'Asset',
  'findings.phase': 'Phase',
  'findings.status': 'Status',
  'findings.cvss': 'CVSS',
  'findings.cwe': 'CWE',
  'findings.owasp': 'OWASP',
  'findings.promote': 'Promote to report',
  'findings.promoted': 'In report',
  'findings.detail': 'Finding detail',
  'findings.evidence': 'Evidence',
  'findings.remediation': 'Remediation',
  'findings.vector': 'CVSS vector',
  'findings.verify': 'Mark verified',
  'assets.title': 'Assets',
  'assets.empty': 'No assets recorded.',
  'assets.emptyHint': 'Start an engagement or let the agent enumerate the scope to populate assets.',
  'assets.kind': 'Kind',
  'assets.value': 'Asset',
  'assets.phase': 'Phase',
  'assets.detail': 'Detail',
  'report.title': 'Reports',
  'report.format': 'Format',
  'report.generate': 'Generate report',
  'report.generating': 'Generating…',
  'report.download': 'Download',
  'report.empty': 'No report generated yet.',
  'report.emptyHint': 'Generate a report from the stored graph, findings and evidence.',
  'report.generatedAt': 'Generated',
  'report.note': 'Built only from the stored graph, findings, approvals and audit trail.',
  'report.history': 'Generated files',
  'report.bundle': 'Export bundle (ZIP)',
  'report.bundling': 'Packing…',
  'report.bundleHint': 'One archive with reports, evidence, findings CSV and state.',
  'report.generateHint': 'Build a draft report from the stored graph, findings and evidence.',
  'report.finalReady': 'Final report ready',
  'report.finalReadyHint': 'The engagement is complete; generating again could duplicate the final set. Download an existing file instead.',
  'report.downloadLatest': 'Download latest report',
  'report.emptyFinalHint': 'The final report set is listed below. Reload if a file is missing.',
  'toast.bundleReady': 'Bundle ready',
  'completion.title': 'Completion',
  'completion.status': 'Status',
  'completion.final': 'Final',
  'completion.draft': 'Draft',
  'completion.openPhases': 'Open phases',
  'completion.allClosed': 'All phases closed',
  'completion.closeHint': 'Close each open phase by marking it done, or skip it with a reason from the phase list.',
  'completion.findings': 'Findings',
  'completion.verifiedFindings': 'Verified findings',
  'completion.evidence': 'Evidence',
  'completion.finish': 'Finish engagement',
  'completion.finishing': 'Finishing…',
  'completion.finishHint': 'Generates the final Markdown, PDF and JSON reports and closes the engagement.',
  'completion.finishBlocked': 'Close the open phases before finishing.',
  'completion.success': 'Engagement completed and final reports generated.',
  'completion.alreadyComplete': 'Engagement is already complete.',
  'completion.finalReport': 'Final report',
  'completion.formats': 'Final formats',
  'audit.title': 'Audit trail',
  'audit.empty': 'No audit records yet.',
  'audit.actor': 'Actor',
  'audit.type': 'Event',
  'audit.detail': 'Detail',
  'audit.time': 'Time',
  'tools.setupContainer': 'Set up Kali container',
  'tools.setupHint': 'Docker is reachable; the Kali container is not running yet.',
  'tools.containerReady': 'Kali container is running and wordlists are synced.',
  'tools.title': 'Tool manager',
  'tools.search': 'Search Kali packages',
  'tools.install': 'Install',
  'tools.remove': 'Remove',
  'tools.installed': 'Installed',
  'tools.notInstalled': 'Not installed',
  'tools.version': 'Version',
  'tools.size': 'Size',
  'tools.category': 'Category',
  'tools.runtime': 'Runtime',
  'tools.dockerHelp': 'The Kali container is unavailable. Start Docker (or join the docker group) and reopen this drawer to install or remove packages. Host execution still works for tools already present.',
  'tools.confirmRemove': 'Remove {name} from the Kali container? Other tools may depend on it.',
  'tools.installing': 'Working…',
  'tools.package': 'Package',
  'tools.noResults': 'No matching packages.',
  'tools.catalog': 'Curated catalogue',
  'tools.searchResults': 'Package index results',
  'tools.log': 'Last operation',
  'tools.hostMode': 'Host fallback',
  'tools.refresh': 'Refresh state',
  'wordlists.ai.title': 'AI enhancement',
  'wordlists.ai.subtitle': 'Expand a list from the engagement context, then keep what fits.',
  'wordlists.ai.ready': 'AI ready',
  'wordlists.ai.unavailable': 'AI unavailable',
  'wordlists.ai.base': 'Base list',
  'wordlists.ai.category': 'Category only',
  'wordlists.ai.count': 'Candidates',
  'wordlists.ai.instruction': 'Instruction',
  'wordlists.ai.instructionPlaceholder': 'e.g. focus on PHP admin panels, backup files and API v2 paths',
  'wordlists.ai.includeContext': 'Include scope and observed paths',
  'wordlists.ai.includeContextHint': 'Sends the selected target, technologies and observed paths to the model provider.',
  'wordlists.ai.generate': 'Generate candidates',
  'wordlists.ai.generating': 'Generating…',
  'wordlists.ai.result': 'AI result',
  'wordlists.ai.added': '{n} new entries',
  'wordlists.ai.overlap': '{n} duplicates removed',
  'wordlists.ai.preview': 'Preview candidates',
  'wordlists.ai.savedAs': 'Saved as {name}',
  'wordlists.ai.provider': '{provider} / {model}',
  'wordlists.ai.consentRequired': 'Tick “Include scope and observed paths” to send engagement context.',
  'wordlists.ai.disabled': 'AI enhancement is disabled in the plugin configuration.',
  'wordlists.ai.recordResult': 'Record result',
  'wordlists.ai.hits': 'Hits (one per line)',
  'wordlists.ai.misses': 'Misses (optional)',
  'wordlists.ai.feedbackSaved': 'Feedback saved: {hits} hits, {misses} misses.',
  'wordlists.ai.source': 'AI',
  'wordlists.ai.adapt': 'Adapt from output',
  'wordlists.ai.adaptHint': 'Generate variants from a tool output already in the engagement.',
  'wordlists.ai.error': 'AI enhancement failed',
  'wordlists.title': 'Wordlists',
  'wordlists.preview': 'Preview',
  'wordlists.upload': 'Upload custom list',
  'wordlists.category': 'Category',
  'wordlists.lines': 'Lines',
  'wordlists.source': 'Source',
  'wordlists.containerPath': 'Container path',
  'wordlists.hostPath': 'Host path',
  'wordlists.copy': 'Copy path',
  'wordlists.copied': 'Path copied',
  'wordlists.sync': 'Sync to container',
  'wordlists.legal': 'Password lists are for authorized testing only. rockyou is represented by a compact derivative; the full list is not bundled.',
  'wordlists.empty': 'No wordlists found.',
  'wordlists.name': 'File name',
  'wordlists.file': 'Choose file',
  'wordlists.uploading': 'Uploading…',
  'osint.title': 'OSINT services',
  'osint.configured': 'Configured',
  'osint.notConfigured': 'Not configured',
  'osint.service': 'Service',
  'osint.category': 'Category',
  'osint.quota': 'Quota',
  'osint.test': 'Test',
  'osint.saveKey': 'Save key',
  'osint.clearKey': 'Clear key',
  'osint.query': 'Query',
  'osint.lookup': 'Look up',
  'osint.result': 'Result',
  'osint.paid': 'Paid',
  'osint.free': 'Free',
  'osint.keyPlaceholder': 'Paste API key (stored by the Host credential service)',
  'osint.empty': 'No OSINT services available.',
  'osint.configuredVia': 'via {source}',
  'osint.facts': '{n} facts recorded',
  'osint.lookupFailed': 'Lookup failed',
  'osint.results': 'OSINT results',
  'osint.resultsSubtitle': 'IP, CIDR, domain and hostname intelligence collected for this engagement.',
  'osint.resultsCount': '{n} results',
  'osint.resultsOne': '{n} result',
  'osint.resultsShort': 'results',
  'osint.resultsShortOne': 'result',
  'osint.resultsEmpty': 'No OSINT results yet',
  'osint.resultsEmptyHint': 'Run pentest_osint for an in-scope target, or configure an OSINT service. Results are collected from the snapshot; nothing is pre-filled.',
  'osint.resultsEmptyServicesHint': 'OSINT services are configured. Run a lookup from the OSINT services drawer; recorded IP, CIDR, domain and hostname facts appear here.',
  'osint.allKinds': 'All',
  'osint.kindFilter': 'Result type',
  'osint.kind.ip': 'IP',
  'osint.kind.cidr': 'CIDR',
  'osint.kind.domain': 'Domain',
  'osint.kind.hostname': 'Hostname',
  'osint.kind.target': 'Target',
  'osint.targets': 'targets',
  'osint.targetOne': '{n} target',
  'osint.targetShortOne': 'target',
  'osint.sources': 'Sources',
  'osint.sourcesShort': 'sources',
  'osint.sourceCount': '{n} sources',
  'osint.sourceOne': '{n} source',
  'osint.sourceShortOne': 'source',
  'osint.sourceEmpty': 'No source recorded.',
  'osint.relationCount': '{n} connections',
  'osint.relationOne': '{n} connection',
  'osint.relationShort': '{n} links',
  'osint.relationShortOne': '{n} link',
  'osint.relationships': 'Connections',
  'osint.noRelationships': 'No graph connections for this target.',
  'osint.identity': 'Identity',
  'osint.asn': 'ASN',
  'osint.country': 'Country',
  'osint.isp': 'ISP / organisation',
  'osint.ptr': 'Reverse DNS',
  'osint.status': 'Status',
  'osint.updated': 'Updated',
  'osint.confidence': 'Confidence',
  'osint.reputation': 'Reputation',
  'osint.malware': 'Malware',
  'osint.blacklists': 'Blacklists',
  'osint.score': 'Score',
  'osint.hostnames': 'Hostnames',
  'osint.domains': 'Domains',
  'osint.attributes': 'Attributes',
  'osint.raw': 'Raw metadata',
  'osint.detail': 'OSINT result detail',
  'osint.openServices': 'OSINT services',
  'osint.report': 'OSINT report',
  'osint.openSource': 'open',
  'osint.lookups': 'Recent lookups',
  'osint.lookupOk': 'ok',
  'osint.searchPlaceholder': 'Filter by target, ASN, source or country',
  'osint.clearFilter': 'Clear filter',
  'osint.noMatch': 'No result matches this filter.',
  'osint.evidence': 'Evidence',
  'mode.title': 'Security mode',
  'mode.safe': 'SAFE',
  'mode.default': 'DEFAULT',
  'mode.safeDesc': 'Exploitation, privesc, lateral movement, exfiltration and credential actions require your approval.',
  'mode.defaultDesc': 'Gated actions run immediately. The operator remains responsible for authorization and scope.',
  'mode.switchToDefault': 'Switch to DEFAULT',
  'mode.switchToSafe': 'Switch to SAFE',
  'mode.bannerDefault': 'DEFAULT MODE — exploitation is not approval-gated. Stay inside the authorized scope.',
  'mode.bannerSafe': 'SAFE MODE — exploitation-class actions wait for your approval.',
  'mode.cancel': 'Keep current mode',
  'mode.confirmTitle': 'Switch to DEFAULT mode?',
  'mode.confirmBody': 'In DEFAULT mode the agent can run exploitation, privilege escalation, lateral movement and credential tooling without asking you first. Only continue if the Rules of Engagement authorize it.',
  'roe.title': 'Rules of Engagement',
  'roe.intro': 'Confirm that you are authorized to test this scope and that the engagement rules below are accurate. This acceptance is recorded in the audit trail and the report.',
  'roe.confirm': 'I confirm I am authorized to perform this assessment against the listed scope and accept the Rules of Engagement.',
  'roe.client': 'Client / asset owner',
  'roe.contact': 'Emergency contact',
  'roe.startDate': 'Start date',
  'roe.endDate': 'End date',
  'roe.notes': 'Rules and constraints',
  'roe.accept': 'Accept and start',
  'roe.required': 'Rules of Engagement must be accepted before gated phases or DEFAULT mode.',
  'roe.disclaimer': 'Testing must stay within the authorized scope. Report out-of-scope discoveries without exploiting them.',
  'roe.acceptedAt': 'Accepted',
  'approval.title': 'Approval required',
  'approval.pending': 'The agent is waiting for your decision.',
  'approval.none': 'No pending approvals.',
  'approval.tool': 'Tool',
  'approval.command': 'Exact command',
  'approval.target': 'Target',
  'approval.phase': 'Phase',
  'approval.worker': 'Worker',
  'approval.rationale': 'Rationale',
  'approval.impact': 'Estimated impact',
  'approval.approveOnce': 'Approve once',
  'approval.approvePhase': 'Approve for this phase',
  'approval.deny': 'Deny',
  'approval.history': 'Approval history',
  'approval.status.pending': 'pending',
  'approval.status.approved_once': 'approved once',
  'approval.status.approved_phase': 'approved for phase',
  'approval.status.denied': 'denied',
  'approval.status.expired': 'expired',
  'approval.category': 'Category',
  'scope.ai.title': 'Build scope with AI',
  'scope.ai.prompt': 'Describe the authorized scope in one prompt',
  'scope.ai.placeholder': 'Example: External perimeter of example.com and 203.0.113.0/24, exclude 203.0.113.5 and internal.example, authorized by Acme, no internal ranges.',
  'scope.ai.build': 'Build scope',
  'scope.ai.busy': 'Building scope…',
  'scope.ai.hint': 'The AI only drafts scope. Review every target and the RoE before accepting; nothing is applied automatically.',
  'scope.ai.summary': 'AI summary',
  'scope.ai.assumptions': 'Assumptions',
  'scope.ai.confidence': 'Confidence',
  'scope.ai.applied': 'Scope fields updated — review and save.',
  'scope.title': 'Scope & engagement',
  'scope.targets': 'Targets',
  'scope.cidrs': 'CIDR ranges',
  'scope.domains': 'Domains',
  'scope.exclusions': 'Exclusions',
  'scope.save': 'Save scope',
  'scope.lifecycle': 'Engagement controls',
  'scope.stop': 'Stop engagement',
  'scope.stopConfirm': 'Stop all active work now? Current evidence and findings are kept; the engagement can be restarted from scratch with the same scope.',
  'scope.restart': 'Restart from scratch',
  'scope.restartConfirm': 'Restart from scratch with the current scope? The current state is archived first; findings, evidence, reports, plan and team board are cleared.',
  'scope.placeholder': 'One entry per line',
  'scope.name': 'Engagement name',
  'scope.client': 'Client',
  'start.title': 'Start an engagement',
  'start.hint': 'Define the authorized scope. Saving starts the engagement and launches the native Red Team agent; if it is unavailable, use Team → Launch agent.',
  'start.name': 'Engagement name',
  'start.client': 'Client / owner',
  'start.targets': 'Targets (one per line)',
  'start.cidrs': 'CIDR ranges',
  'start.domains': 'Domains',
  'start.exclusions': 'Exclusions',
  'start.button': 'Start engagement',
  'start.starting': 'Starting…',
  'team.title': 'Agent team',
  'team.plan': 'Plan team',
  'team.launchAgent': 'Launch agent',
  'team.launching': 'Launching…',
  'team.launched': 'Agent launched.',
  'team.launchHint': 'Start the native Red Team agent for this engagement.',
  'team.planning': 'Planning…',
  'team.planned': 'Plan ready',
  'team.empty': 'No team plan yet',
  'team.emptyHint': 'Plan the engagement to assign roles, shared tasks, budgets and independent QC. Then delegate with the native subagent and team_task tools.',
  'team.planTitle': 'Delegation plan',
  'team.goal': 'Goal',
  'team.steps': 'Plan steps',
  'team.maxParallel': 'Max parallel',
  'team.roles': 'Roles',
  'team.rolesEmpty': 'No roles assigned',
  'team.tasks': 'Shared tasks',
  'team.noTasks': 'No shared tasks yet',
  'team.focus': 'Focus',
  'team.owner': 'Owner',
  'team.unassigned': 'Unassigned',
  'team.role': 'Role',
  'team.budget': 'Budget',
  'team.budgetLeft': '{left} of {total} left',
  'team.budgetUnlimited': 'No limit',
  'team.budget.tools': 'Tools',
  'team.budget.tokens': 'Tokens',
  'team.budget.minutes': 'Minutes',
  'team.dependencies': 'Dependencies',
  'team.blockedBy': 'Blocked by',
  'team.noDeps': 'No dependencies',
  'team.status': 'Status',
  'team.priority': 'Priority',
  'team.status.pending': 'Pending',
  'team.status.ready': 'Ready',
  'team.status.in_progress': 'In progress',
  'team.status.review': 'In review',
  'team.status.running': 'In progress',
  'team.status.blocked': 'Blocked',
  'team.status.done': 'Done',
  'team.status.completed': 'Done',
  'team.status.failed': 'Failed',
  'team.priority.low': 'Low',
  'team.priority.normal': 'Normal',
  'team.priority.high': 'High',
  'team.priority.critical': 'Critical',
  'team.critic': 'Independent QC',
  'team.criticVerdict': 'Verdict',
  'team.criticChecks': 'Checks',
  'team.critic.pass': 'Pass',
  'team.critic.fail': 'Fail',
  'team.critic.warn': 'Warn',
  'team.critic.none': 'No critic verdict yet',
  'team.runCritic': 'Run critic',
  'team.update': 'Update task',
  'team.completeTask': 'Mark done',
  'team.focusOn': 'Focus agents',
  'team.reassign': 'Reassign',
  'team.handoff': 'Hand off',
  'team.prompt': 'Delegation prompt',
  'team.copyPrompt': 'Copy prompt',
  'team.downloadPrompt': 'Download prompt',
  'team.promptCopied': 'Prompt copied',
  'team.promptFailed': 'Could not copy the prompt',
  'team.agent': 'Agent',
  'team.agentPlaceholder': 'agent-name',
  'team.agentsPlaceholder': 'agent-a, agent-b',
  'team.reason': 'Reason',
  'team.reasonPlaceholder': 'Why this change is needed',
  'team.openTask': 'Select task',
  'team.selectTask': 'Select a task to update it',
  'team.updated': 'Team updated',
  'team.busy': 'Working…',
  'team.planMissing': 'Plan not generated',
  'team.ownerRequired': 'Enter an agent name',
  'team.reasonRequired': 'A handoff needs a reason',
  'team.handoffNoOwner': 'Only an owned task can be handed off',
  'team.selectFirst': 'Select a task first',
  'team.tools': 'Tools',
  'team.created': 'Created',
  'toast.saved': 'Saved',
  'toast.error': 'Action failed',
  'toast.copied': 'Copied',
  'toast.approved': 'Approved',
  'toast.denied': 'Denied',
  'toast.modeChanged': 'Security mode changed',
  'toast.reportReady': 'Report generated',
  'toast.installed': 'Installed',
  'toast.removed': 'Removed',
  'toast.synced': 'Wordlists synced',
  'ui.lang.en': 'English',
  'ui.lang.ru': 'Русский',
}

RT.dicts.ru = {
  'app.title': 'Ред Тим',
  'app.subtitle': 'Панель управления работами по PTES',
  'error.boundaryTitle': 'Не удалось отрисовать вкладку',
  'error.boundaryBody': 'Остальная панель продолжает работать, данные работ не изменены. Повторите попытку или переключите вкладку.',
  'common.close': 'Закрыть',
  'common.cancel': 'Отмена',
  'common.save': 'Сохранить',
  'common.refresh': 'Обновить',
  'common.loading': 'Загрузка…',
  'common.error': 'Ошибка',
  'common.retry': 'Повторить',
  'common.none': 'Нет',
  'common.copy': 'Копировать',
  'common.copied': 'Скопировано',
  'common.search': 'Поиск',
  'common.all': 'Все',
  'common.details': 'Подробности',
  'common.download': 'Скачать',
  'common.unknown': 'неизвестно',
  'common.yes': 'Да',
  'common.no': 'Нет',
  'common.add': 'Добавить',
  'common.ok': 'ОК',
  'common.seconds': '{n} с',
  'status.mode.default': 'DEFAULT',
  'status.mode.safe': 'SAFE',
  'status.progress': 'Прогресс',
  'status.session': 'Сессия',
  'status.engagement': 'Работы',
  'status.draft': 'Черновик',
  'status.active': 'Активны',
  'status.paused': 'Пауза',
  'status.closed': 'Закрыты',
  'status.noEngagement': 'Работы ещё не начаты. Запустите их из чата инструментом pentest_* или создайте здесь.',
  'status.roe': 'Rules of Engagement',
  'status.roeOk': 'RoE приняты',
  'status.roeMissing': 'RoE не приняты',
  'status.start': 'Начать работы',
  'status.scope': 'Скоуп',
  'status.lang': 'Язык',
  'status.approvals': 'Ожидают подтверждения: {n}',
  'status.approvalsShort': 'Подтверждения',
  'toolbar.label': 'Действия панели',
  'toolbar.more': 'Ещё действия',
  'toolbar.moreShort': 'Ещё',
  'tools.curatedCount': 'инструментов установлено',
  'tools.containerRequired': 'Требуется контейнер Kali',
  'tools.dockerError': 'Детали ошибки Docker',
  'tools.retryDocker': 'Повторить Docker',
  'wordlists.linesShown': 'строк показано',
  'osint.keyHelp': 'Ключи хранятся в службе учётных данных хоста и не возвращаются на страницу. Бесплатные сервисы работают без ключа.',
  'osint.all': 'Все',
  'osint.darkweb': 'Даркнет',
  'osint.leak': 'Утечки / breaches',
  'osint.legalWarning': 'Запросы к утечкам и даркнету выполняются явно, с бюджетом, аудитом и требуют авторизации. Никогда не сохраняйте пароли в открытом виде.',
  'approval.queue': 'Запрос {index} из {total}',
  'approval.inScope': 'В скоупе',
  'approval.scopeYes': 'да',
  'approval.scopeNo': 'нет — цель вне принятого скоупа',
  'approval.scopeUnknown': 'неизвестно (нет совпадения в скоупе)',
  'approval.phaseWarn': 'Нажмите ещё раз, чтобы разрешить все оставшиеся гейтованные действия этой категории в данной фазе.',
  'findings.count': 'Находок: {n}',
  'findings.filter': 'Фильтр по критичности',
  'findings.status.unverified': 'не подтверждена',
  'findings.status.verified': 'подтверждена',
  'findings.status.exploited': 'эксплуатирована',
  'findings.status.reported': 'в отчёте',
  'audit.rows': 'Записей: {n}',
  'status.targets': 'целей',
  'status.cidrs': 'CIDR',
  'status.domains': 'доменов',
  'status.runtime': 'Среда',
  'status.degraded': 'резервный режим хоста',
  'status.dockerUnavailable': 'Docker недоступен',
  'status.rescan': 'Обновить инструменты',
  'evidence.title': 'Доказательства',
  'evidence.subtitle': 'Доказательства с хешами: снимки, HTTP-обмены, вывод инструментов и заметки.',
  'evidence.count': 'Элементов: {n}',
  'evidence.bytes': '{size}',
  'evidence.filterAll': 'Все',
  'evidence.screenshots': 'Снимки',
  'evidence.http': 'HTTP',
  'evidence.tool': 'Вывод инструментов',
  'evidence.json': 'Данные',
  'evidence.notes': 'Заметки',
  'evidence.empty': 'Доказательства пока не собраны.',
  'evidence.emptyHint': 'Снимки, ответы API, вывод инструментов и оценки собираются автоматически; агент может добавлять заметки через pentest_evidence_add.',
  'evidence.sha': 'SHA-256',
  'evidence.target': 'Цель',
  'evidence.linked': 'Связанная находка',
  'evidence.download': 'Скачать',
  'evidence.package': 'Скачать пакет доказательств',
  'evidence.packaging': 'Упаковка…',
  'evidence.addNote': 'Добавить заметку',
  'evidence.noteTitle': 'Заметка-доказательство',
  'evidence.noteText': 'Что наблюдалось и почему это важно',
  'evidence.save': 'Сохранить доказательство',
  'evidence.saved': 'Доказательство сохранено.',
  'evidence.kind': 'Тип',
  'evidence.size': 'Размер',
  'evidence.collected': 'Собрано',
  'evidence.open': 'Открыть',
  'evidence.copyHash': 'Копировать хеш',
  'evidence.copied': 'Скопировано',
  'evidence.sensitive': 'Чувствительно',
  'evidence.redacted': 'Скрыто',
  'evidence.noPreview': 'Предпросмотр недоступен.',
  'evidence.none': 'не связано',
  'evidence.selectFinding': 'Связать с находкой (необязательно)',
  'evidence.link': 'Связать с находкой',
  'evidence.linkedOk': 'Доказательство связано.',
  'evidence.packageReady': 'Пакет доказательств готов.',
  'evidence.filterEmpty': 'Доказательств этого типа нет.',
  'api.title': 'API-тест',
  'api.discovery': 'Обнаружение',
  'api.subtitle': 'Обнаружение, инвентаризация схем и контролируемый фаззинг API.',
  'api.baseUrl': 'Базовый URL',
  'api.discover': 'Найти эндпоинты',
  'api.discovering': 'Поиск…',
  'api.endpoints': 'Эндпоинты',
  'api.spec': 'OpenAPI',
  'api.graphql': 'GraphQL',
  'api.source': 'Источник',
  'api.method': 'Метод',
  'api.path': 'Путь',
  'api.status': 'Статус',
  'api.auth': 'Авторизация',
  'api.params': 'Параметры',
  'api.requests': 'Запросов',
  'api.anomalies': 'Аномалии',
  'api.lastFuzz': 'Последний фаззинг',
  'api.noEndpoints': 'Инвентаря API пока нет. Запустите поиск по базовому URL в скоупе или попросите агента вызвать pentest_api_discover.',
  'api.scopeNote': 'Поиск и фаззинг ограничены принятым скоупом и требуют принятых Rules of Engagement.',
  'api.fuzzNote': 'Фаззинг ограничен по частоте и количеству; для запусков используйте pentest_api_fuzz.',
  'api.found': 'Найдено эндпоинтов: {n}',
  'api.none': 'не найдено',
  'api.updated': 'Обновлено',
  'api.copy': 'Копировать URL',
  'api.copied': 'URL скопирован',
  'api.badgeSpec': 'спека',
  'api.badgeObserved': 'трафик',
  'api.badgeWord': 'пробинг',
  'api.badgeScript': 'скрипт',
  'api.emptyGraphql': 'интроспекция недоступна',
  'browser.title': 'Веб-тест',
  'browser.subtitle': 'Сессии Chromium под управлением агента в рамках скоупа работ.',
  'browser.available': 'Браузер готов',
  'browser.unavailable': 'Браузер недоступен',
  'browser.noSessions': 'Сессий браузера пока нет. Попросите агента запустить её через pentest_browser (действие «launch»).',
  'browser.session': 'Сессия',
  'browser.url': 'URL',
  'browser.lastAction': 'Последнее действие',
  'browser.screenshots': 'Снимков',
  'browser.network': 'Запросов',
  'browser.console': 'Консоль',
  'browser.close': 'Закрыть сессию',
  'browser.refresh': 'Обновить',
  'browser.scopeNote': 'Навигация ограничена принятым скоупом работ; заблокированные попытки записываются.',
  'browser.latestShot': 'Последний снимок',
  'browser.startedByAgent': 'Запущено агентом',
  'browser.active': 'активна',
  'browser.cookies': 'Cookies',
  'browser.storage': 'Ключей хранилища',
  'browser.noShot': 'Снимков пока нет.',
  'status.browser': 'Веб-тест',
  'status.audit': 'Журнал аудита',
  'status.tools': 'Менеджер инструментов',
  'status.wordlists': 'Словари',
  'status.osint': 'OSINT',
  'status.settings': 'Скоуп и RoE',
  'tab.flow': 'Граф',
  'tab.activity': 'Активность',
  'tab.findings': 'Находки',
  'tab.assets': 'Активы',
  'tab.osint': 'OSINT',
  'tab.report': 'Отчёт',
  'tab.team': 'Команда',
  'tab.audit': 'Аудит',
  'tabs.label': 'Разделы панели',
  'phase.title': 'Фазы',
  'phase.pre-engagement': 'Подготовка',
  'phase.recon': 'Разведка',
  'phase.enumeration': 'Перечисление',
  'phase.vulnerability-analysis': 'Анализ уязвимостей',
  'phase.exploitation': 'Эксплуатация',
  'phase.privilege-escalation': 'Повышение привилегий',
  'phase.lateral-movement': 'Горизонтальное перемещение',
  'phase.post-exploitation': 'Постэксплуатация',
  'phase.reporting': 'Отчётность',
  'phase.status.pending': 'ожидает',
  'phase.status.running': 'выполняется',
  'phase.status.done': 'завершена',
  'phase.status.blocked': 'заблокирована',
  'phase.status.skipped': 'пропущена',
  'phase.tools': 'Инструменты',
  'phase.workers': 'Воркеры',
  'phase.note': 'Заметка',
  'phase.advance': 'Далее',
  'phase.setRunning': 'Запустить',
  'phase.setDone': 'Завершить',
  'phase.block': 'Блокировать',
  'phase.skip': 'Пропустить',
  'phase.skipTitle': 'Пропустить или заблокировать фазу',
  'phase.skipReason': 'Причина',
  'phase.skipPlaceholder': 'Почему фаза пропущена или заблокирована? Причина попадёт в ограничения отчёта.',
  'phase.skipHint': 'Пропущенная или заблокированная фаза фиксируется как ограничение в итоговом отчёте. Причина обязательна и записывается в аудит.',
  'phase.skipRequired': 'Для пропуска или блокировки фазы нужна причина.',
  'phase.skipConfirm': 'Подтвердить',
  'phase.skipSaving': 'Сохранение…',
  'phase.clearFilter': 'Показать все фазы',
  'severity.critical': 'критическая',
  'severity.high': 'высокая',
  'severity.medium': 'средняя',
  'severity.low': 'низкая',
  'severity.info': 'информационная',
  'nodeStatus.open': 'открыт',
  'nodeStatus.observed': 'наблюдается',
  'nodeStatus.discovered': 'обнаружен',
  'nodeStatus.ok': 'успешно',
  'nodeStatus.verified': 'подтверждена',
  'nodeStatus.reported': 'в отчёте',
  'nodeStatus.running': 'выполняется',
  'nodeStatus.failed': 'ошибка',
  'nodeStatus.denied': 'отклонён',
  'nodeStatus.blocked': 'заблокирован',
  'nodeStatus.unverified': 'не подтверждена',
  'nodeStatus.exploited': 'эксплуатирована',
  'nodeStatus.skipped': 'пропущена',
  'flow.open': 'Открыть',
  'flow.title': 'Граф работ',
  'flow.empty': 'Граф пуст',
  'flow.emptyHint': 'Цели, интенты, факты, находки и активы появятся здесь по ходу работ.',
  'flow.fit': 'Вписать',
  'flow.fitHint': 'Вписать весь граф, включая все колонки',
  'flow.fitAll': 'Всё сразу',
  'flow.fitAllHint': 'Отдалить так, чтобы все колонки были видны одновременно',
  'flow.offscreen': '\u2192 ещё колонок: {n}',
  'flow.offscreenOne': '\u2192 ещё 1 колонка',
  'flow.offscreenHint': 'Вписать все колонки, чтобы увидеть остальную часть графа',
  'flow.zoomIn': 'Приблизить',
  'flow.zoomOut': 'Отдалить',
  'flow.legend': 'Обозначения',
  'flow.links': 'связей: {n}',
  'flow.confidence': 'Достоверность',
  'flow.sectionEmpty': 'В графе пока нет раздела «{type}»',
  'flow.stack': 'стек',
  'flow.stackHint': 'Стековая раскладка сохраняет читаемость карточек в узкой панели',
  'flow.stackFitHint': 'Сбросить масштаб стека и вернуться к первому разделу',
  'flow.more': '+{n} узлов не показано',
  'flow.filtered': 'Фильтр по фазе',
  'flow.node.goal': 'Цель',
  'flow.node.intent': 'Интент',
  'flow.node.fact': 'Факт',
  'flow.node.finding': 'Находка',
  'flow.node.asset': 'Актив',
  'flow.edge.spawns': 'порождает',
  'flow.edge.yields': 'даёт',
  'flow.edge.derived_from': 'получено из',
  'flow.edge.proves': 'доказывает',
  'flow.edge.parent': 'родитель',
  'inspector.title': 'Инспектор',
  'inspector.status': 'Статус',
  'inspector.phase': 'Фаза',
  'inspector.confidence': 'Достоверность',
  'inspector.asset': 'Актив',
  'inspector.created': 'Создан',
  'inspector.toolRun': 'Запуск инструмента',
  'inspector.command': 'Команда',
  'inspector.exit': 'Код возврата',
  'inspector.output': 'Вывод',
  'inspector.meta': 'Метаданные',
  'inspector.connections': 'Связи',
  'inspector.close': 'Закрыть инспектор',
  'inspector.empty': 'Выберите узел для просмотра.',
  'activity.title': 'Активность инструментов',
  'activity.empty': 'Вызовов инструментов ещё не было.',
  'activity.emptyHint': 'Здесь появятся вызовы инструментов с выводом и средой выполнения.',
  'activity.clearFilters': 'Сбросить фильтры',
  'activity.filter.phase': 'Фаза',
  'activity.filter.tool': 'Инструмент',
  'activity.filter.worker': 'Воркер',
  'activity.exit': 'код',
  'activity.duration': 'длительность',
  'activity.stdout': 'stdout',
  'activity.stderr': 'stderr',
  'activity.kill': 'Остановить',
  'activity.killConfirm': 'Остановить процесс? Запуск будет отмечен как убитый в журнале аудита.',
  'activity.expand': 'Показать вывод',
  'activity.collapse': 'Скрыть вывод',
  'activity.runtime': 'среда',
  'activity.approval': 'подтверждение',
  'activity.status.running': 'выполняется',
  'activity.status.ok': 'успешно',
  'activity.status.failed': 'ошибка',
  'activity.status.blocked': 'заблокирован',
  'activity.status.denied': 'отклонён',
  'activity.status.killed': 'остановлен',
  'activity.status.timeout': 'таймаут',
  'activity.status.pending': 'ожидает',
  'activity.truncated': 'вывод обрезан',
  'findings.title': 'Находки',
  'findings.empty': 'Находок нет.',
  'findings.emptyHint': 'Находки появятся здесь, когда агент зафиксирует и проверит их.',
  'findings.filterEmpty': 'Находок этой критичности нет.',
  'findings.showAll': 'Показать все уровни',
  'findings.severity': 'Критичность',
  'findings.name': 'Находка',
  'findings.asset': 'Актив',
  'findings.phase': 'Фаза',
  'findings.status': 'Статус',
  'findings.cvss': 'CVSS',
  'findings.cwe': 'CWE',
  'findings.owasp': 'OWASP',
  'findings.promote': 'В отчёт',
  'findings.promoted': 'В отчёте',
  'findings.detail': 'Описание находки',
  'findings.evidence': 'Доказательства',
  'findings.remediation': 'Рекомендации',
  'findings.vector': 'Вектор CVSS',
  'findings.verify': 'Отметить проверенной',
  'assets.title': 'Активы',
  'assets.empty': 'Активов нет.',
  'assets.emptyHint': 'Начните работы или дайте агенту перечислить скоуп, чтобы заполнить активы.',
  'assets.kind': 'Тип',
  'assets.value': 'Актив',
  'assets.phase': 'Фаза',
  'assets.detail': 'Детали',
  'report.title': 'Отчёты',
  'report.format': 'Формат',
  'report.generate': 'Сформировать отчёт',
  'report.generating': 'Формирование…',
  'report.download': 'Скачать',
  'report.empty': 'Отчёт ещё не сформирован.',
  'report.emptyHint': 'Сформируйте отчёт по сохранённому графу, находкам и доказательствам.',
  'report.generatedAt': 'Сформирован',
  'report.note': 'Строится только по сохранённому графу, находкам, подтверждениям и журналу аудита.',
  'report.history': 'Файлы отчётов',
  'report.bundle': 'Экспорт архива (ZIP)',
  'report.bundling': 'Упаковка…',
  'report.bundleHint': 'Один архив: отчёты, доказательства, таблица находок и состояние.',
  'report.generateHint': 'Сформировать черновик отчёта по сохранённому графу, находкам и доказательствам.',
  'report.finalReady': 'Итоговый отчёт готов',
  'report.finalReadyHint': 'Работы завершены; повторная генерация может создать дубликат итогового комплекта. Скачайте готовый файл.',
  'report.downloadLatest': 'Скачать последний отчёт',
  'report.emptyFinalHint': 'Итоговый комплект отчётов указан ниже. Обновите список, если файл отсутствует.',
  'toast.bundleReady': 'Архив готов',
  'completion.title': 'Завершение',
  'completion.status': 'Статус',
  'completion.final': 'Итоговый',
  'completion.draft': 'Черновик',
  'completion.openPhases': 'Открытые фазы',
  'completion.allClosed': 'Все фазы закрыты',
  'completion.closeHint': 'Закройте каждую открытую фазу: отметьте её завершённой или пропустите с причиной в списке фаз.',
  'completion.findings': 'Находки',
  'completion.verifiedFindings': 'Подтверждённые находки',
  'completion.evidence': 'Доказательства',
  'completion.finish': 'Завершить работы',
  'completion.finishing': 'Завершение…',
  'completion.finishHint': 'Формирует итоговые отчёты Markdown, PDF и JSON и закрывает работы.',
  'completion.finishBlocked': 'Закройте открытые фазы перед завершением.',
  'completion.success': 'Работы завершены, итоговые отчёты сформированы.',
  'completion.alreadyComplete': 'Работы уже завершены.',
  'completion.finalReport': 'Итоговый отчёт',
  'completion.formats': 'Итоговые форматы',
  'audit.title': 'Журнал аудита',
  'audit.empty': 'Записей аудита нет.',
  'audit.actor': 'Актор',
  'audit.type': 'Событие',
  'audit.detail': 'Детали',
  'audit.time': 'Время',
  'tools.setupContainer': 'Создать контейнер Kali',
  'tools.setupHint': 'Docker доступен, контейнер Kali ещё не запущен.',
  'tools.containerReady': 'Контейнер Kali запущен, словари синхронизированы.',
  'tools.title': 'Менеджер инструментов',
  'tools.search': 'Поиск пакетов Kali',
  'tools.install': 'Установить',
  'tools.remove': 'Удалить',
  'tools.installed': 'Установлен',
  'tools.notInstalled': 'Не установлен',
  'tools.version': 'Версия',
  'tools.size': 'Размер',
  'tools.category': 'Категория',
  'tools.runtime': 'Среда',
  'tools.dockerHelp': 'Контейнер Kali недоступен. Запустите Docker (или добавьте пользователя в группу docker) и откройте панель заново: установка и удаление требуют контейнер. Инструменты, уже установленные на хосте, работают.',
  'tools.confirmRemove': 'Удалить {name} из контейнера Kali? От него могут зависеть другие инструменты.',
  'tools.installing': 'Выполняется…',
  'tools.package': 'Пакет',
  'tools.noResults': 'Подходящих пакетов нет.',
  'tools.catalog': 'Каталог',
  'tools.searchResults': 'Результаты поиска по индексу',
  'tools.log': 'Последняя операция',
  'tools.hostMode': 'Резервный режим хоста',
  'tools.refresh': 'Обновить состояние',
  'wordlists.ai.title': 'ИИ-расширение',
  'wordlists.ai.subtitle': 'Дополните словарь по контексту работ и оставьте подходящее.',
  'wordlists.ai.ready': 'ИИ готов',
  'wordlists.ai.unavailable': 'ИИ недоступен',
  'wordlists.ai.base': 'Базовый словарь',
  'wordlists.ai.category': 'Только категория',
  'wordlists.ai.count': 'Кандидатов',
  'wordlists.ai.instruction': 'Инструкция',
  'wordlists.ai.instructionPlaceholder': 'например: PHP-админки, бэкапы и пути API v2',
  'wordlists.ai.includeContext': 'Передать скоуп и найденные пути',
  'wordlists.ai.includeContextHint': 'Отправляет выбранную цель, технологии и найденные пути провайдеру модели.',
  'wordlists.ai.generate': 'Сгенерировать кандидатов',
  'wordlists.ai.generating': 'Генерация…',
  'wordlists.ai.result': 'Результат ИИ',
  'wordlists.ai.added': 'Новых строк: {n}',
  'wordlists.ai.overlap': 'Удалено дублей: {n}',
  'wordlists.ai.preview': 'Просмотр кандидатов',
  'wordlists.ai.savedAs': 'Сохранено как {name}',
  'wordlists.ai.provider': '{provider} / {model}',
  'wordlists.ai.consentRequired': 'Отметьте «Передать скоуп и найденные пути», чтобы отправить контекст.',
  'wordlists.ai.disabled': 'ИИ-расширение отключено в конфигурации плагина.',
  'wordlists.ai.recordResult': 'Записать результат',
  'wordlists.ai.hits': 'Сработавшие (по одной в строке)',
  'wordlists.ai.misses': 'Не сработавшие (необязательно)',
  'wordlists.ai.feedbackSaved': 'Обратная связь сохранена: попаданий {hits}, промахов {misses}.',
  'wordlists.ai.source': 'ИИ',
  'wordlists.ai.adapt': 'Адаптировать по выводу',
  'wordlists.ai.adaptHint': 'Сгенерировать варианты по выводу инструмента из этих работ.',
  'wordlists.ai.error': 'Ошибка ИИ-расширения',
  'wordlists.title': 'Словари',
  'wordlists.preview': 'Просмотр',
  'wordlists.upload': 'Загрузить свой словарь',
  'wordlists.category': 'Категория',
  'wordlists.lines': 'Строк',
  'wordlists.source': 'Источник',
  'wordlists.containerPath': 'Путь в контейнере',
  'wordlists.hostPath': 'Путь на хосте',
  'wordlists.copy': 'Копировать путь',
  'wordlists.copied': 'Путь скопирован',
  'wordlists.sync': 'Синхронизировать в контейнер',
  'wordlists.legal': 'Парольные словари — только для авторизованного тестирования. rockyou представлен компактной производной, полный список не включён.',
  'wordlists.empty': 'Словари не найдены.',
  'wordlists.name': 'Имя файла',
  'wordlists.file': 'Выбрать файл',
  'wordlists.uploading': 'Загрузка…',
  'osint.title': 'Сервисы OSINT',
  'osint.configured': 'Настроен',
  'osint.notConfigured': 'Не настроен',
  'osint.service': 'Сервис',
  'osint.category': 'Категория',
  'osint.quota': 'Квота',
  'osint.test': 'Проверить',
  'osint.saveKey': 'Сохранить ключ',
  'osint.clearKey': 'Удалить ключ',
  'osint.query': 'Запрос',
  'osint.lookup': 'Найти',
  'osint.result': 'Результат',
  'osint.paid': 'Платный',
  'osint.free': 'Бесплатный',
  'osint.keyPlaceholder': 'Вставьте API-ключ (хранится службой учётных данных хоста)',
  'osint.empty': 'Сервисы OSINT недоступны.',
  'osint.configuredVia': 'источник: {source}',
  'osint.facts': 'Записано фактов: {n}',
  'osint.lookupFailed': 'Запрос не выполнен',
  'osint.results': 'Результаты OSINT',
  'osint.report': 'OSINT-отчёт',
  'osint.resultsSubtitle': 'Разведданные по IP, CIDR, доменам и хостам, собранные в рамках этих работ.',
  'osint.resultsCount': '{n} результатов',
  'osint.resultsOne': '{n} результат',
  'osint.resultsShort': 'результатов',
  'osint.resultsShortOne': 'результат',
  'osint.resultsEmpty': 'Результатов OSINT пока нет',
  'osint.resultsEmptyHint': 'Запустите pentest_osint для цели в скоупе или настройте сервис OSINT. Результаты берутся из снимка состояния, ничего не подставляется заранее.',
  'osint.resultsEmptyServicesHint': 'Сервисы OSINT настроены. Выполните запрос в панели сервисов OSINT; записанные факты по IP, CIDR, доменам и хостам появятся здесь.',
  'osint.allKinds': 'Все',
  'osint.kindFilter': 'Тип результата',
  'osint.kind.ip': 'IP',
  'osint.kind.cidr': 'CIDR',
  'osint.kind.domain': 'Домен',
  'osint.kind.hostname': 'Хост',
  'osint.kind.target': 'Цель',
  'osint.targets': 'целей',
  'osint.targetOne': '{n} цель',
  'osint.targetShortOne': 'цель',
  'osint.sources': 'Источники',
  'osint.sourcesShort': 'источников',
  'osint.sourceCount': '{n} источников',
  'osint.sourceOne': '{n} источник',
  'osint.sourceShortOne': 'источник',
  'osint.sourceEmpty': 'Источник не записан.',
  'osint.relationCount': '{n} связей',
  'osint.relationOne': '{n} связь',
  'osint.relationShort': '{n} связей',
  'osint.relationShortOne': '{n} связь',
  'osint.relationships': 'Связи',
  'osint.noRelationships': 'Связей с графом для этой цели нет.',
  'osint.identity': 'Идентификация',
  'osint.asn': 'ASN',
  'osint.country': 'Страна',
  'osint.isp': 'ISP / организация',
  'osint.ptr': 'Обратный DNS',
  'osint.status': 'Статус',
  'osint.updated': 'Обновлено',
  'osint.confidence': 'Достоверность',
  'osint.reputation': 'Репутация',
  'osint.malware': 'Вредоносное ПО',
  'osint.blacklists': 'Чёрные списки',
  'osint.score': 'Оценка',
  'osint.hostnames': 'Хосты',
  'osint.domains': 'Домены',
  'osint.attributes': 'Атрибуты',
  'osint.raw': 'Исходные метаданные',
  'osint.detail': 'Детали результата OSINT',
  'osint.openServices': 'Сервисы OSINT',
  'osint.openSource': 'открыть',
  'osint.lookups': 'Последние запросы',
  'osint.lookupOk': 'успешно',
  'osint.searchPlaceholder': 'Фильтр по цели, ASN, источнику или стране',
  'osint.clearFilter': 'Сбросить фильтр',
  'osint.noMatch': 'Ни один результат не подходит под фильтр.',
  'osint.evidence': 'Доказательство',
  'mode.title': 'Режим безопасности',
  'mode.safe': 'SAFE',
  'mode.default': 'DEFAULT',
  'mode.safeDesc': 'Эксплуатация, повышение привилегий, перемещение, выгрузка и работа с учётными данными требуют подтверждения.',
  'mode.defaultDesc': 'Действия выполняются сразу. Ответственность за авторизацию и скоуп остаётся на операторе.',
  'mode.switchToDefault': 'Переключить в DEFAULT',
  'mode.switchToSafe': 'Переключить в SAFE',
  'mode.bannerDefault': 'РЕЖИМ DEFAULT — эксплуатация не требует подтверждения. Не выходите за авторизованный скоуп.',
  'mode.bannerSafe': 'РЕЖИМ SAFE — действия класса эксплуатации ждут подтверждения оператора.',
  'mode.cancel': 'Оставить режим',
  'mode.confirmTitle': 'Переключиться в DEFAULT?',
  'mode.confirmBody': 'В режиме DEFAULT агент сможет запускать эксплуатацию, повышение привилегий, горизонтальное перемещение и работу с учётными данными без запроса. Продолжайте только если это разрешено Rules of Engagement.',
  'roe.title': 'Rules of Engagement',
  'roe.intro': 'Подтвердите, что вы уполномочены тестировать этот скоуп и что правила ниже верны. Принятие фиксируется в журнале аудита и отчёте.',
  'roe.confirm': 'Подтверждаю, что уполномочен проводить оценку в указанном скоупе, и принимаю Rules of Engagement.',
  'roe.client': 'Клиент / владелец активов',
  'roe.contact': 'Контакт для экстренной связи',
  'roe.startDate': 'Дата начала',
  'roe.endDate': 'Дата окончания',
  'roe.notes': 'Правила и ограничения',
  'roe.accept': 'Принять и начать',
  'roe.required': 'Rules of Engagement должны быть приняты до гейтованных фаз или режима DEFAULT.',
  'roe.disclaimer': 'Работы должны оставаться в авторизованном скоупе. Об обнаруженном вне скоупа сообщайте, не эксплуатируя.',
  'roe.acceptedAt': 'Принято',
  'approval.title': 'Требуется подтверждение',
  'approval.pending': 'Агент ждёт вашего решения.',
  'approval.none': 'Ожидающих подтверждений нет.',
  'approval.tool': 'Инструмент',
  'approval.command': 'Точная команда',
  'approval.target': 'Цель',
  'approval.phase': 'Фаза',
  'approval.worker': 'Воркер',
  'approval.rationale': 'Обоснование',
  'approval.impact': 'Ожидаемое воздействие',
  'approval.approveOnce': 'Разрешить один раз',
  'approval.approvePhase': 'Разрешить для этой фазы',
  'approval.deny': 'Отклонить',
  'approval.history': 'История подтверждений',
  'approval.status.pending': 'ожидает',
  'approval.status.approved_once': 'разрешено один раз',
  'approval.status.approved_phase': 'разрешено для фазы',
  'approval.status.denied': 'отклонено',
  'approval.status.expired': 'истекло',
  'approval.category': 'Категория',
  'scope.ai.title': 'Собрать скоуп с AI',
  'scope.ai.prompt': 'Опишите авторизованный скоуп одним запросом',
  'scope.ai.placeholder': 'Пример: внешний периметр example.com и 203.0.113.0/24, исключить 203.0.113.5 и internal.example, заказчик Acme, внутренние диапазоны не включать.',
  'scope.ai.build': 'Собрать скоуп',
  'scope.ai.busy': 'Сбор скоупа…',
  'scope.ai.hint': 'AI только готовит черновик. Проверьте каждую цель и RoE перед принятием; ничего не применяется автоматически.',
  'scope.ai.summary': 'Резюме AI',
  'scope.ai.assumptions': 'Допущения',
  'scope.ai.confidence': 'Уверенность',
  'scope.ai.applied': 'Поля скоупа заполнены — проверьте и сохраните.',
  'scope.title': 'Скоуп и работы',
  'scope.targets': 'Цели',
  'scope.cidrs': 'Диапазоны CIDR',
  'scope.domains': 'Домены',
  'scope.exclusions': 'Исключения',
  'scope.save': 'Сохранить скоуп',
  'scope.lifecycle': 'Управление проектом',
  'scope.stop': 'Остановить проект',
  'scope.stopConfirm': 'Остановить все активные работы? Доказательства и находки сохранятся; проект можно перезапустить с тем же скоупом.',
  'scope.restart': 'Начать заново',
  'scope.restartConfirm': 'Начать заново с текущим скоупом? Текущее состояние сначала архивируется; находки, доказательства, отчёты, план и команда будут очищены.',
  'scope.placeholder': 'По одному значению в строке',
  'scope.name': 'Название работ',
  'scope.client': 'Клиент',
  'start.title': 'Начать работы',
  'start.hint': 'Определите авторизованный скоуп. Агент также может начать работы через pentest_start_engagement.',
  'start.name': 'Название работ',
  'start.client': 'Клиент / владелец',
  'start.targets': 'Цели (по одной в строке)',
  'start.cidrs': 'Диапазоны CIDR',
  'start.domains': 'Домены',
  'start.exclusions': 'Исключения',
  'start.button': 'Начать работы',
  'start.starting': 'Запуск…',
  'team.title': 'Команда агентов',
  'team.plan': 'Спланировать команду',
  'team.launchAgent': 'Запустить агента',
  'team.launching': 'Запуск…',
  'team.launched': 'Агент запущен.',
  'team.launchHint': 'Запустить нативного Red Team агента для этого проекта.',
  'team.planning': 'Планирование…',
  'team.planned': 'План готов',
  'team.empty': 'Плана команды пока нет',
  'team.emptyHint': 'Спланируйте работы, чтобы назначить роли, общие задачи, бюджеты и независимый контроль. Затем делегируйте нативными инструментами subagent и team_task.',
  'team.planTitle': 'План делегирования',
  'team.goal': 'Цель',
  'team.steps': 'Шаги плана',
  'team.maxParallel': 'Максимум параллельно',
  'team.roles': 'Роли',
  'team.rolesEmpty': 'Роли не назначены',
  'team.tasks': 'Общие задачи',
  'team.noTasks': 'Общих задач пока нет',
  'team.focus': 'Фокус',
  'team.owner': 'Владелец',
  'team.unassigned': 'Не назначен',
  'team.role': 'Роль',
  'team.budget': 'Бюджет',
  'team.budgetLeft': 'Осталось {left} из {total}',
  'team.budgetUnlimited': 'Без лимита',
  'team.budget.tools': 'Инструменты',
  'team.budget.tokens': 'Токены',
  'team.budget.minutes': 'Минуты',
  'team.dependencies': 'Зависимости',
  'team.blockedBy': 'Блокируется',
  'team.noDeps': 'Зависимостей нет',
  'team.status': 'Статус',
  'team.priority': 'Приоритет',
  'team.status.pending': 'Ожидает',
  'team.status.ready': 'Готова',
  'team.status.in_progress': 'В работе',
  'team.status.review': 'На проверке',
  'team.status.running': 'В работе',
  'team.status.blocked': 'Заблокирована',
  'team.status.done': 'Готово',
  'team.status.completed': 'Готово',
  'team.status.failed': 'Провалена',
  'team.priority.low': 'Низкий',
  'team.priority.normal': 'Обычный',
  'team.priority.high': 'Высокий',
  'team.priority.critical': 'Критический',
  'team.critic': 'Независимый контроль',
  'team.criticVerdict': 'Вердикт',
  'team.criticChecks': 'Проверки',
  'team.critic.pass': 'Пройдено',
  'team.critic.fail': 'Провалено',
  'team.critic.warn': 'Предупреждение',
  'team.critic.none': 'Вердикта критика пока нет',
  'team.runCritic': 'Запустить критика',
  'team.update': 'Обновить задачу',
  'team.completeTask': 'Закрыть задачу',
  'team.focusOn': 'Сфокусировать агентов',
  'team.reassign': 'Переназначить',
  'team.handoff': 'Передать',
  'team.prompt': 'Промпт делегирования',
  'team.copyPrompt': 'Копировать промпт',
  'team.downloadPrompt': 'Скачать промпт',
  'team.promptCopied': 'Промпт скопирован',
  'team.promptFailed': 'Не удалось скопировать промпт',
  'team.agent': 'Агент',
  'team.agentPlaceholder': 'agent-name',
  'team.agentsPlaceholder': 'agent-a, agent-b',
  'team.reason': 'Причина',
  'team.reasonPlaceholder': 'Почему нужно изменение',
  'team.openTask': 'Выбрать задачу',
  'team.selectTask': 'Выберите задачу для изменения',
  'team.updated': 'Команда обновлена',
  'team.busy': 'Выполняется…',
  'team.planMissing': 'План не сформирован',
  'team.ownerRequired': 'Укажите имя агента',
  'team.reasonRequired': 'Для передачи нужна причина',
  'team.handoffNoOwner': 'Передать можно только задачу с владельцем',
  'team.selectFirst': 'Сначала выберите задачу',
  'team.tools': 'Инструменты',
  'team.created': 'Создано',
  'toast.saved': 'Сохранено',
  'toast.error': 'Действие не выполнено',
  'toast.copied': 'Скопировано',
  'toast.approved': 'Разрешено',
  'toast.denied': 'Отклонено',
  'toast.modeChanged': 'Режим безопасности изменён',
  'toast.reportReady': 'Отчёт сформирован',
  'toast.installed': 'Установлено',
  'toast.removed': 'Удалено',
  'toast.synced': 'Словари синхронизированы',
  'ui.lang.en': 'English',
  'ui.lang.ru': 'Русский',
}

RT.langListeners = new Set()

/** Notify mounted views that the panel language changed. */
RT.applyLang = function (next) {
  RT.lang = next === 'ru' ? 'ru' : 'en'
  RT.langListeners.forEach(function (listener) {
    try { listener(RT.lang) } catch (e) { /* a listener must not break the toggle */ }
  })
}

/** Subscribe one component to the panel language. */
RT.useLang = function () {
  var hook = React.useState(RT.lang)
  var setLang = hook[1]
  React.useEffect(function () {
    RT.langListeners.add(setLang)
    return function () { RT.langListeners.delete(setLang) }
  }, [])
  return hook[0]
}

RT.t = function (lang, key, vars) {
  var dict = RT.dicts[lang] || RT.dicts.en
  var text = dict[key]
  if (text === undefined) text = RT.dicts.en[key]
  if (text === undefined) return key
  if (vars) {
    Object.keys(vars).forEach(function (name) {
      text = text.split('{' + name + '}').join(String(vars[name]))
    })
  }
  return text
}

/* --------------------------------- helpers -------------------------------- */

RT.fmt = {
  time: function (iso) {
    if (!iso) return '—'
    var date = new Date(iso)
    if (isNaN(date.getTime())) return String(iso)
    return date.toLocaleString(undefined, {
      month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit',
    })
  },
  clock: function (iso) {
    if (!iso) return '—'
    var date = new Date(iso)
    if (isNaN(date.getTime())) return String(iso)
    return date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  },
  duration: function (ms) {
    var value = Number(ms)
    if (!isFinite(value) || value < 0) return '—'
    if (value < 1000) return value + 'ms'
    if (value < 60000) return (value / 1000).toFixed(value < 10000 ? 1 : 0) + 's'
    var minutes = Math.floor(value / 60000)
    var seconds = Math.round((value % 60000) / 1000)
    return minutes + 'm ' + seconds + 's'
  },
  shortId: function (id) {
    var text = String(id || '')
    return text.length > 12 ? text.slice(0, 6) + '…' + text.slice(-4) : text
  },
  bytes: function (n) {
    var value = Number(n) || 0
    if (value < 1024) return value + ' B'
    if (value < 1048576) return (value / 1024).toFixed(1) + ' KB'
    return (value / 1048576).toFixed(1) + ' MB'
  },
  severity: function (node) {
    if (node && node.severity) return node.severity
    var score = Number(node && node.cvss)
    if (!isFinite(score)) return 'info'
    if (score >= 9) return 'critical'
    if (score >= 7) return 'high'
    if (score >= 4) return 'medium'
    if (score > 0) return 'low'
    return 'info'
  },
  num: function (value, fallback) {
    var n = Number(value)
    return isFinite(n) ? n : fallback
  },
}

RT.severityTextVar = function (severity) {
  var raw = RT.severityVar(severity)
  return 'color-mix(in srgb, ' + raw + ' 62%, var(--dsw-alias-label-primary, #111))'
}

RT.severityVar = function (severity) {
  if (severity === 'critical') return 'var(--rt-critical, #e5484d)'
  if (severity === 'high') return 'var(--rt-high, #e07a36)'
  if (severity === 'medium') return 'var(--rt-medium, #d4a017)'
  if (severity === 'low') return 'var(--rt-low, #3b82c4)'
  return 'var(--dsw-alias-label-secondary, #8a8f98)'
}

RT.typeVar = function (type) {
  if (type === 'goal') return 'var(--rt-goal, var(--dsw-alias-state-business-primary, #3b82f6))'
  if (type === 'intent') return 'var(--rt-intent, #8b5cf6)'
  if (type === 'fact') return 'var(--rt-fact, var(--dsw-alias-state-success-primary, #2f9e6b))'
  if (type === 'finding') return 'var(--rt-finding, var(--dsw-alias-state-error-primary, #e5484d))'
  return 'var(--rt-asset, var(--dsw-alias-state-warn-primary, #d4a017))'
}

/** Plural form for a count: EN [one, other], RU [one, few, many]. */
RT.plural = function (lang, n, en, ru) {
  var count = Math.abs(Number(n) || 0)
  if (lang === 'ru') {
    var a = count % 100
    var b = a % 10
    if (a > 10 && a < 20) return ru[2]
    if (b > 1 && b < 5) return ru[1]
    if (b === 1) return ru[0]
    return ru[2]
  }
  return count === 1 ? en[0] : en[1]
}

RT.splitLines = function (text) {
  return String(text || '').split(/\r?\n/).map(function (line) { return line.trim() }).filter(Boolean)
}

/**
 * Next focusable tab for a roving tablist. Returns null when the key is not a
 * tablist navigation key, so callers can leave the event to the browser.
 */
RT.nextTabIndex = function (count, index, key) {
  var total = Number(count) || 0
  if (total < 1) return null
  var current = Number(index)
  if (!isFinite(current) || current < 0 || current >= total) current = 0
  if (key === 'ArrowRight' || key === 'ArrowDown') return (current + 1) % total
  if (key === 'ArrowLeft' || key === 'ArrowUp') return (current - 1 + total) % total
  if (key === 'Home') return 0
  if (key === 'End') return total - 1
  return null
}

RT.copyText = function (text) {
  if (!text) return Promise.resolve(false)
  if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(text).then(function () { return true }).catch(function () { return false })
  return Promise.resolve(false)
}

/* ----------------------------------- API ---------------------------------- */

RT.api = function (path, options) {
  var opts = options || {}
  var request = {
    method: opts.method || 'GET',
    cache: 'no-store',
    headers: { accept: 'application/json' },
  }
  if (opts.body !== undefined) {
    request.headers['content-type'] = 'application/json'
    request.body = JSON.stringify(opts.body)
  }
  if (opts.headers) Object.keys(opts.headers).forEach(function (key) { request.headers[key] = opts.headers[key] })
  return fetch(path, request).then(function (response) {
    return response.text().then(function (text) {
      var body = null
      try { body = text ? JSON.parse(text) : {} } catch (e) { body = { error: text.slice(0, 400) } }
      if (!response.ok) {
        var error = new Error((body && (body.error || body.message)) || ('HTTP ' + response.status))
        error.status = response.status
        error.body = body
        throw error
      }
      return body
    })
  })
}

RT.stateUrl = function (sessionId, lang) {
  return '/dsh-redteam/state?sessionId=' + encodeURIComponent(sessionId) + '&lang=' + encodeURIComponent(lang || 'en')
}

/**
 * Live snapshot: SSE when available, with a slow poll as a safety net. The
 * stream reconnects itself after a Host restart.
 */
RT.useSnapshot = function (sessionId, lang) {
  var stateHook = React.useState({ snapshot: null, error: '', loading: true, connected: false })
  var state = stateHook[0]
  var setState = stateHook[1]
  var reloadHook = React.useState(0)
  var setReload = reloadHook[1]

  React.useEffect(function () {
    if (!sessionId) return undefined
    var alive = true
    var source
    var poll
    var reconnect

    function accept(next) {
      if (!alive) return
      setState({ snapshot: next, error: '', loading: false, connected: true })
    }

    function load() {
      RT.api(RT.stateUrl(sessionId, lang))
        .then(accept)
        .catch(function (error) {
          if (!alive) return
          setState(function (prev) {
            return { snapshot: prev.snapshot, error: String(error.message || error), loading: false, connected: false }
          })
        })
    }

    function connect() {
      if (typeof EventSource === 'undefined') return
      try {
        source = new EventSource('/dsh-redteam/stream?sessionId=' + encodeURIComponent(sessionId))
        source.addEventListener('state', function (event) {
          try { accept(JSON.parse(event.data)) } catch (e) { /* ignore malformed frame */ }
        })
        source.onerror = function () {
          if (!alive) return
          if (source) { source.close(); source = undefined }
          reconnect = setTimeout(connect, 4000)
        }
      } catch (e) {
        source = undefined
      }
    }

    load()
    connect()
    poll = setInterval(load, 5000)
    return function () {
      alive = false
      if (poll) clearInterval(poll)
      if (reconnect) clearTimeout(reconnect)
      if (source) source.close()
    }
  }, [sessionId, lang, reloadHook[0]])

  return {
    snapshot: state.snapshot,
    error: state.error,
    loading: state.loading,
    connected: state.connected,
    reload: function () { setReload(function (value) { return value + 1 }) },
    replace: function (next) {
      if (next) setState({ snapshot: next, error: '', loading: false, connected: true })
    },
  }
}

/** One operator action; returns the Host result and updates the snapshot. */
RT.useActions = function (sessionId, applySnapshot) {
  var busyHook = React.useState('')
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var toastHook = React.useState(null)
  var toast = toastHook[0]
  var setToast = toastHook[1]

  function act(action, payload) {
    setBusy(action)
    return RT.api('/dsh-redteam/action', {
      method: 'POST',
      body: { sessionId: sessionId, action: action, payload: payload || {} },
    }).then(function (result) {
      if (result && result.state) applySnapshot(result.state)
      return result
    }).then(function (result) {
      setBusy('')
      return result
    }).catch(function (error) {
      setBusy('')
      setToast({ kind: 'error', text: String(error.message || error) })
      throw error
    })
  }

  return { act: act, busy: busy, toast: toast, setToast: setToast }
}

/* ---------------------------------- styles -------------------------------- */

RT.css = [
  '.rt-root{position:relative;display:flex;flex-direction:column;height:100%;min-height:0;color:var(--dsw-alias-label-primary,#e6e6e6);font-size:13px;line-height:1.45;background:var(--dsw-specific-sidebar-fill,var(--dsw-alias-bg-base,#16181d));container:rt-root / inline-size;}',
  '.rt-root{--rt-accent:var(--dsw-alias-state-business-primary,#3b82f6); --rt-goal:var(--dsw-alias-state-business-primary,#3b82f6); --rt-intent:#8b5cf6; --rt-fact:var(--dsw-alias-state-success-primary,#22c55e); --rt-finding:var(--dsw-alias-state-error-primary,#ef4444); --rt-asset:var(--dsw-alias-state-warn-primary,#f59e0b); --rt-critical:var(--dsw-alias-state-error-primary,#ef4444); --rt-high:#e07a36; --rt-medium:var(--dsw-alias-state-warn-primary,#f59e0b); --rt-low:var(--dsw-alias-state-business-primary,#3b82f6); --rt-ok-text:color-mix(in srgb,var(--dsw-alias-state-success-primary,#22c55e) 60%,var(--dsw-alias-label-primary,#111)); --rt-warn-text:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#f59e0b) 55%,var(--dsw-alias-label-primary,#111)); --rt-err-text:color-mix(in srgb,var(--dsw-alias-state-error-primary,#ef4444) 68%,var(--dsw-alias-label-primary,#111));}',
  '.rt-root *{box-sizing:border-box;scrollbar-width:thin;}',
  '.rt-root h1,.rt-root h2,.rt-root h3,.rt-root h4{margin:0;font-weight:600;}',
  '.rt-scroll{overflow:auto;min-height:0;}',
  '.rt-header{border-bottom:1px solid var(--dsw-alias-border-l2,#30343b);padding:10px 12px;display:flex;flex-direction:column;gap:7px;flex:none;min-width:0;position:sticky;top:0;z-index:20;background:var(--dsw-specific-sidebar-fill,var(--dsw-alias-bg-base,#16181d));}',
  '.rt-title-row{display:flex;align-items:center;gap:8px;min-width:0;flex-wrap:wrap;}',
  '.rt-title{font-size:15px;font-weight:650;letter-spacing:.01em;white-space:nowrap;}',
  '.rt-sub{font-size:12px;color:var(--dsw-alias-label-secondary,#9aa0aa);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
  '.rt-spacer{flex:1 1 auto;}',
  '.rt-badge{display:inline-flex;align-items:center;gap:4px;padding:1px 7px;border-radius:999px;font-size:11.5px;font-weight:650;letter-spacing:.04em;border:1px solid transparent;white-space:nowrap;}',
  '.rt-badge.safe{color:var(--dsw-alias-label-primary,#e6e6e6);border-color:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 55%,transparent);background:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 16%,var(--dsw-alias-bg-layer-1,#1d2026));}',
  '.rt-badge.safe::before{content:"";width:6px;height:6px;border-radius:999px;flex:none;background:var(--dsw-alias-state-warn-primary,#e0a030);}',
  '.rt-badge.default{color:var(--dsw-alias-label-primary,#e6e6e6);border-color:color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 55%,transparent);background:color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 16%,var(--dsw-alias-bg-layer-1,#1d2026));}',
  '.rt-badge.default::before{content:"";width:6px;height:6px;border-radius:999px;flex:none;background:var(--dsw-alias-state-success-primary,#2f9e6b);}',
  '.rt-badge.neutral{color:var(--dsw-alias-label-secondary,#9aa0aa);border-color:var(--dsw-alias-border-l2,#30343b);background:var(--dsw-alias-bg-layer-1,#1d2026);}',
  '.rt-badge.danger{color:var(--dsw-alias-label-primary,#e6e6e6);border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 55%,transparent);background:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 15%,var(--dsw-alias-bg-layer-1,#1d2026));}',
  '.rt-badge.danger::before{content:"";width:6px;height:6px;border-radius:999px;flex:none;background:var(--dsw-alias-state-error-primary,#e5484d);}',
  '.rt-btn{appearance:none;border:1px solid var(--dsw-alias-border-l2,#30343b);background:var(--dsw-alias-bg-layer-1,#1d2026);color:inherit;border-radius:8px;padding:5px 10px;font-size:12.5px;font-weight:550;cursor:pointer;display:inline-flex;align-items:center;gap:6px;white-space:nowrap;transition:background 120ms ease,border-color 120ms ease,color 120ms ease;}',
  '.rt-btn:hover:not(:disabled){background:var(--dsw-alias-bg-layer-2,#252932);border-color:var(--dsw-alias-border-l2,#464b55);}',
  '.rt-btn:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#4f8cff);outline-offset:2px;}',
  '.rt-btn:disabled{opacity:.45;cursor:default;}',
  '.rt-btn.primary{background:var(--dsw-alias-label-primary,#111);border-color:transparent;color:var(--dsw-alias-bg-base,#fff);}',
  '.rt-btn.primary:hover:not(:disabled){background:color-mix(in srgb,var(--dsw-alias-label-primary,#111) 88%,var(--dsw-alias-bg-base,#fff));}',
  '.rt-btn.danger{color:var(--rt-err-text);border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 45%,transparent);}',
  '.rt-btn.ghost{border-color:transparent;background:transparent;}',
  '.rt-btn.sm{padding:3px 8px;font-size:11.5px;border-radius:6px;}',
  '.rt-btn.icon{padding:4px;width:26px;height:26px;justify-content:center;}',
  '.rt-progress{height:6px;border-radius:999px;background:var(--dsw-alias-bg-layer-2,#252932);overflow:hidden;flex:1 1 auto;min-width:60px;}',
  '.rt-progress>span{display:block;height:100%;border-radius:999px;background:var(--rt-accent);transition:width 200ms ease;}',
  '.rt-toolbar{display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0;max-width:100%;}',
  '.rt-toolbar-secondary,.rt-toolbar-action{flex:0 0 auto;}',
  '.rt-toolbar .rt-btn-label{overflow:hidden;text-overflow:ellipsis;}',
  '.rt-label-compact{display:none;}',
  '.rt-more{position:relative;display:none;flex:0 0 auto;}',
  '.rt-more>summary{list-style:none;cursor:pointer;}',
  '.rt-more>summary::-webkit-details-marker{display:none;}',
  '.rt-more-trigger{min-width:32px;justify-content:center;font-size:16px;line-height:1;}',
  '.rt-more-dots{font-weight:800;letter-spacing:1px;}',
  '.rt-more-menu{position:absolute;right:0;top:calc(100% + 5px);z-index:60;width:236px;max-width:calc(100vw - 24px);max-height:min(60vh,420px);overflow:auto;padding:5px;border:1px solid var(--dsw-alias-border-l2,#464b55);border-radius:10px;background:var(--dsw-alias-bg-layer-2,#252932);box-shadow:0 14px 36px color-mix(in srgb,var(--dsw-alias-label-primary,#111) 32%,transparent);display:flex;flex-direction:column;gap:2px;animation:rt-fade-in 120ms ease-out;}',
  '.rt-more-item{appearance:none;border:0;background:transparent;color:inherit;display:flex;align-items:center;gap:9px;min-height:36px;padding:7px 9px;border-radius:7px;font:inherit;font-size:12.5px;text-align:left;cursor:pointer;}',
  '.rt-more-item:hover,.rt-more-item:focus-visible{background:var(--dsw-alias-bg-layer-1,#1d2026);}',
  '.rt-more-item:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#7aa2ff);outline-offset:-2px;}',
  '.rt-banner{font-size:12px;padding:5px 10px;border-radius:6px;border:1px solid transparent;display:flex;gap:6px;align-items:center;flex-wrap:wrap;flex:none;min-width:0;overflow-wrap:anywhere;}',
  '.rt-banner.default{color:var(--dsw-alias-label-primary,#e6e6e6);background:color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 12%,var(--dsw-alias-bg-layer-1,#1d2026));border-color:color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 38%,transparent);}',
  '.rt-banner.default svg{color:var(--dsw-alias-state-success-primary,#2f9e6b);}',
  '.rt-banner.safe{color:var(--dsw-alias-label-primary,#e6e6e6);background:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 11%,var(--dsw-alias-bg-layer-1,#1d2026));border-color:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 38%,transparent);}',
  '.rt-banner.safe svg{color:var(--dsw-alias-state-warn-primary,#e0a030);}',
  '.rt-banner.error{color:var(--dsw-alias-state-error-primary,#e5484d);background:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 9%,transparent);border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 30%,transparent);}',
  '.rt-main{display:flex;min-height:0;flex:1 1 auto;container:rt-main / inline-size;min-width:0;}',
  '.rt-phasebar{width:176px;flex:none;border-right:1px solid var(--dsw-alias-border-l2,#30343b);display:flex;flex-direction:column;min-height:0;background:color-mix(in srgb,var(--dsw-alias-bg-base,#16181d) 55%,transparent);}',
  '.rt-phasebar-head{padding:9px 10px 6px;font-size:11.5px;font-weight:650;letter-spacing:.06em;text-transform:uppercase;color:var(--dsw-alias-label-secondary,#9aa0aa);display:flex;align-items:center;gap:6px;}',
  '.rt-phases{overflow:auto;padding:0 6px 8px;}',
  '.rt-phase{width:100%;text-align:left;border:1px solid transparent;background:transparent;color:inherit;border-radius:8px;padding:7px 7px;display:flex;gap:7px;align-items:flex-start;cursor:pointer;font-size:12px;transition:background 120ms ease,border-color 120ms ease;}',
  '.rt-phase:hover{background:var(--dsw-alias-bg-layer-1,#1d2026);}',
  '.rt-phase:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#7aa2ff);outline-offset:-2px;}',
  '.rt-phase[data-status="running"]{background:color-mix(in srgb,var(--rt-accent) 7%,transparent);}',
  '.rt-phase[aria-pressed="true"]{background:var(--dsw-alias-bg-layer-2,#252932);border-color:var(--dsw-alias-border-l2,#464b55);}',
  '.rt-phase-dot{width:8px;height:8px;border-radius:999px;margin-top:5px;flex:none;background:var(--dsw-alias-state-idle-primary,#6b7280);}',
  '.rt-phase-dot.running{background:var(--dsw-alias-brand-primary,#4f8cff);box-shadow:0 0 0 3px color-mix(in srgb,var(--dsw-alias-brand-primary,#4f8cff) 22%,transparent);}',
  '.rt-phase-dot.done{background:var(--dsw-alias-state-success-primary,#2f9e6b);}',
  '.rt-phase-dot.blocked{background:var(--dsw-alias-state-error-primary,#e5484d);}',
  '.rt-phase-dot.skipped{background:var(--dsw-alias-state-warn-primary,#e0a030);}',
  '.rt-phase-body{min-width:0;flex:1;}',
  '.rt-phase-name{font-size:12px;line-height:1.3;overflow:hidden;text-overflow:ellipsis;}',
  '.rt-phase-meta{font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
  '.rt-phase-chip{display:inline-flex;align-items:center;gap:5px;min-width:0;max-width:100%;padding:2px 8px;border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:999px;background:var(--dsw-alias-bg-layer-1,#1d2026);font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
  '.rt-content{flex:1 1 auto;min-width:0;min-height:0;display:flex;flex-direction:column;}',
  '.rt-tabs{display:flex;gap:2px;padding:6px 10px 0;border-bottom:1px solid var(--dsw-alias-border-l2,#30343b);flex:none;overflow-x:auto;scroll-snap-type:x proximity;scrollbar-width:none;position:sticky;top:0;z-index:10;background:var(--dsw-specific-sidebar-fill,var(--dsw-alias-bg-base,#16181d));}',
  '.rt-tabs::-webkit-scrollbar{display:none}',
  '.rt-tab{border:0;background:transparent;color:var(--dsw-alias-label-secondary,#9aa0aa);padding:7px 9px;border-bottom:2px solid transparent;cursor:pointer;font-size:12px;font-weight:550;white-space:nowrap;scroll-snap-align:start;transition:color 140ms ease,border-color 140ms ease,background-color 140ms ease;}',
  '.rt-tab[aria-selected="true"]{color:var(--dsw-alias-label-primary,#e6e6e6);border-bottom-color:var(--rt-accent);font-weight:650;background:color-mix(in srgb,var(--rt-accent) 8%,transparent);}',
  '.rt-tab:hover{color:var(--dsw-alias-label-primary,#e6e6e6);background:color-mix(in srgb,var(--dsw-alias-label-secondary,#9aa0aa) 8%,transparent);}',
  '.rt-tab:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#7aa2ff);outline-offset:-2px;}',
  '.rt-tab-count{display:inline-flex;align-items:center;justify-content:center;min-width:18px;margin-left:5px;padding:0 5px;border-radius:999px;background:var(--dsw-alias-bg-layer-2,#252932);color:var(--dsw-alias-label-secondary,#9aa0aa);font-size:11.5px;font-weight:600;}',
  '.rt-tab[aria-selected="true"] .rt-tab-count{color:var(--dsw-alias-label-primary,#e6e6e6);background:color-mix(in srgb,var(--rt-accent) 18%,var(--dsw-alias-bg-layer-2,#252932));}',
  '.rt-pane{flex:1 1 auto;min-height:0;overflow:auto;position:relative;animation:rt-fade-in 120ms ease-out;}',
  /* The flow graph is a canvas, not a document: it must fill the pane instead of
     collapsing to its intrinsic 320px and leaving an empty column below it. */
  '#rt-tabpanel-flow{display:flex;flex-direction:column;overflow:hidden;}',
  '#rt-tabpanel-flow>div{display:flex;flex-direction:column;flex:1 1 auto;min-height:0!important;height:auto;}',
  '#rt-tabpanel-flow .rt-flow-root{flex:1 1 auto;min-height:0;}',
  /* The OSINT board owns its own scroll regions: the result grid scrolls while
     the header and filters stay pinned, and the detail panel overlays the grid
     instead of reflowing it. */
  '#rt-tabpanel-osint{display:flex;flex-direction:column;overflow:hidden;}',
  '#rt-tabpanel-osint>div{display:flex;flex-direction:column;flex:1 1 auto;min-height:0!important;height:auto;}',
  '#rt-tabpanel-osint .rt-osint{flex:1 1 auto;min-height:0;}',
  '.rt-status-strip{display:flex;align-items:center;gap:8px;min-height:32px;max-height:32px;padding:0 10px;border-bottom:1px solid var(--dsw-alias-border-l2,#30343b);background:color-mix(in srgb,var(--dsw-alias-bg-base,#16181d) 88%,var(--dsw-alias-bg-layer-1,#1d2026));font-size:11.5px;flex:none;overflow:hidden;}',
  '.rt-status-strip .rt-progress{height:4px;min-width:44px;max-width:140px;}',
  '.rt-status-strip .rt-btn.sm{padding:2px 6px;font-size:11.5px;}',
  '.rt-empty{padding:26px 18px;text-align:center;color:var(--dsw-alias-label-secondary,#9aa0aa);font-size:12.5px;display:flex;flex-direction:column;align-items:center;gap:7px;}',
  '.rt-empty strong{color:var(--dsw-alias-label-primary,#e6e6e6);font-size:13.5px;font-weight:600;}',
  '.rt-empty .rt-btn{margin-top:3px;}',
  '.rt-kv{display:grid;grid-template-columns:minmax(80px,110px) minmax(0,1fr);gap:4px 10px;font-size:12px;}',
  '.rt-kv dt{color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '.rt-kv dd{margin:0;min-width:0;word-break:break-word;}',
  '.rt-mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;}',
  '.rt-code{background:var(--dsw-alias-markdown-code-block,var(--dsw-alias-bg-layer-2,#252932));border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:6px;padding:7px 8px;white-space:pre-wrap;word-break:break-word;max-height:220px;overflow:auto;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;line-height:1.45;}',
  '.rt-table{width:100%;border-collapse:collapse;font-size:12px;}',
  '.rt-table th{position:sticky;top:0;background:var(--dsw-specific-sidebar-fill,var(--dsw-alias-bg-base,#16181d));text-align:left;font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--dsw-alias-label-secondary,#9aa0aa);padding:7px 8px;border-bottom:1px solid var(--dsw-alias-border-l1,#30343b);white-space:nowrap;z-index:1;}',
  '.rt-table td{padding:6px 8px;border-bottom:1px solid color-mix(in srgb,var(--dsw-alias-border-l1,#30343b) 60%,transparent);vertical-align:top;}',
  '.rt-table tr.click{cursor:pointer;}',
  '.rt-table tr.click:hover td{background:var(--dsw-alias-bg-layer-1,#1d2026);}',
  '.rt-chip{display:inline-flex;align-items:center;gap:4px;padding:0 7px;border-radius:6px;font-size:11.5px;border:1px solid var(--dsw-alias-border-l2,#30343b);background:var(--dsw-alias-bg-layer-1,#1d2026);white-space:nowrap;}',
  '.rt-dot{width:7px;height:7px;border-radius:999px;display:inline-block;flex:none;}',
  '.rt-sev{display:inline-flex;align-items:center;gap:5px;font-weight:600;font-size:11.5px;text-transform:capitalize;}',
  '.rt-row{display:flex;align-items:center;gap:6px;min-width:0;flex-wrap:wrap;}',
  '.rt-col{display:flex;flex-direction:column;gap:2px;min-width:0;}',
  '.rt-section{padding:10px 12px;border-bottom:1px solid var(--dsw-alias-border-l2,#30343b);}',
  '.rt-section:last-child{border-bottom:0;}',
  '.rt-section-title{font-size:11.5px;font-weight:650;letter-spacing:.05em;text-transform:uppercase;color:var(--dsw-alias-label-secondary,#9aa0aa);margin-bottom:7px;display:flex;align-items:center;gap:6px;}',
  '.rt-input,.rt-select,.rt-textarea{width:100%;background:var(--dsw-alias-bg-layer-1,#1d2026);border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:8px;color:inherit;padding:5px 7px;font-size:12px;font-family:inherit;}',
  '.rt-input:focus,.rt-select:focus,.rt-textarea:focus{outline:2px solid var(--dsw-alias-brand-primary,#4f8cff);outline-offset:-1px;border-color:transparent;}',
  '.rt-textarea{resize:vertical;min-height:64px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;}',
  '.rt-field{display:flex;flex-direction:column;gap:3px;font-size:12px;}',
  '.rt-field>span{color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '.rt-grid2{display:grid;grid-template-columns:1fr 1fr;gap:8px;}',
  '.rt-team{display:flex;flex-direction:column;gap:0;min-width:0;}',
  '.rt-team-head{display:flex;align-items:center;gap:6px;padding:8px 10px;border-bottom:1px solid var(--dsw-alias-border-l2,#30343b);position:sticky;top:0;z-index:8;background:var(--dsw-specific-sidebar-fill,var(--dsw-alias-bg-base,#16181d));flex-wrap:wrap;min-width:0;}',
  '.rt-team-head strong{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}',
  '.rt-team-section{padding:9px 10px;border-bottom:1px solid var(--dsw-alias-border-l1,#30343b);min-width:0;}',
  '.rt-team-cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:6px;margin-top:6px;}',
  '.rt-team-card,.rt-team-card-head strong,.rt-team-meta,.rt-team-focus{overflow-wrap:anywhere;word-break:break-word;}',
  '.rt-team-card .rt-chip{white-space:normal;max-width:100%;overflow-wrap:anywhere;text-align:left;}',
  '.rt-team-card .rt-team-meta{min-width:0;}',
  '.rt-team-card,.rt-team-card-head strong,.rt-team-meta,.rt-team-focus{overflow-wrap:anywhere;word-break:break-word;}',
  '.rt-team-card .rt-chip{white-space:normal;max-width:100%;overflow-wrap:anywhere;text-align:left;}',
  '.rt-team-card .rt-team-meta{min-width:0;}',
  '.rt-team-card{border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:8px;background:var(--dsw-alias-bg-layer-1,#1d2026);padding:7px 8px;min-width:0;display:flex;flex-direction:column;gap:4px;}',
  '.rt-team-card[data-selected="true"]{border-color:var(--rt-accent);box-shadow:inset 0 0 0 1px color-mix(in srgb,var(--rt-accent) 45%,transparent);}',
  '.rt-team-card-head{display:flex;align-items:center;gap:5px;min-width:0;flex-wrap:wrap;}',
  '.rt-team-card-head strong{font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1 1 auto;min-width:0;}',
  '.rt-team-meta{display:flex;align-items:center;gap:4px;flex-wrap:wrap;font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '.rt-team-focus{display:inline-flex;align-items:center;gap:4px;padding:0 6px;border-radius:999px;border:1px dashed color-mix(in srgb,var(--rt-accent) 45%,transparent);font-size:11.5px;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}',
  '.rt-team-budgets{display:flex;flex-direction:column;gap:5px;margin-top:6px;}',
  '.rt-team-budget{display:grid;grid-template-columns:minmax(58px,72px) minmax(40px,1fr) auto;gap:7px;align-items:center;font-size:11.5px;min-width:0;}',
  '.rt-team-budget>span:first-child{color:var(--dsw-alias-label-secondary,#9aa0aa);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
  '.rt-team-budget>span:last-child{font-variant-numeric:tabular-nums;white-space:nowrap;color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '.rt-team-editor{display:flex;flex-direction:column;gap:6px;border:1px solid var(--dsw-alias-border-l2,#464b55);border-radius:8px;padding:8px;background:color-mix(in srgb,var(--rt-accent) 4%,var(--dsw-alias-bg-layer-1,#1d2026));margin-top:6px;min-width:0;}',
  '.rt-team-editor .rt-row{gap:5px;}',
  '.rt-team-editor .rt-input,.rt-team-editor .rt-select{min-width:0;flex:1 1 96px;}',
  '.rt-team-critic{display:flex;flex-direction:column;gap:5px;margin-top:5px;}',
  '.rt-team-checks{display:flex;flex-direction:column;gap:3px;}',
  '.rt-team-check{display:flex;align-items:flex-start;gap:5px;font-size:11.5px;min-width:0;}',
  '.rt-team-check .rt-dot{margin-top:4px;}',
  '.rt-team-prompt{white-space:pre-wrap;max-height:180px;overflow:auto;}',
  '.rt-team-actions{display:flex;align-items:center;gap:5px;flex-wrap:wrap;margin-top:5px;}',
  '.rt-toast{position:absolute;left:12px;right:12px;bottom:12px;padding:7px 10px;border-radius:7px;font-size:12px;display:flex;gap:8px;align-items:center;z-index:30;box-shadow:0 8px 24px rgba(0,0,0,.28);}',
  '.rt-toast.error{background:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 20%,var(--dsw-alias-bg-layer-2,#252932));border:1px solid color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 50%,transparent);}',
  '.rt-toast.ok{background:color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 18%,var(--dsw-alias-bg-layer-2,#252932));border:1px solid color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 45%,transparent);}',
  '.rt-overlay{position:absolute;inset:0;background:rgba(0,0,0,.45);display:flex;align-items:stretch;justify-content:flex-end;z-index:40;}',
  '.rt-drawer{width:min(440px,100%);height:100%;background:var(--dsw-alias-bg-layer-1,#20242b);border-left:1px solid var(--dsw-alias-border-l2,#464b55);display:flex;flex-direction:column;box-shadow:-8px 0 28px color-mix(in srgb,var(--dsw-alias-label-primary,#111) 28%,transparent);animation:rt-slide-in 200ms cubic-bezier(.2,0,0,1);}',
  '.rt-drawer-head{display:flex;align-items:center;gap:8px;min-height:44px;padding:8px 12px;border-bottom:1px solid var(--dsw-alias-border-l2,#30343b);flex:none;position:sticky;top:0;z-index:3;background:var(--dsw-alias-bg-layer-1,#20242b);min-width:0;}',
  '.rt-drawer-head strong{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}',
  '.rt-drawer-body{flex:1 1 auto;min-height:0;overflow:auto;padding:10px 12px;display:flex;flex-direction:column;gap:9px;scroll-padding-top:10px;}',
  '.rt-modal-wrap{position:absolute;inset:0;background:rgba(0,0,0,.5);display:flex;align-items:center;justify-content:center;z-index:60;padding:12px;}',
  '.rt-modal{width:min(420px,100%);max-height:86vh;overflow:auto;background:var(--dsw-alias-bg-layer-1,#20242b);border:1px solid var(--dsw-alias-border-l2,#464b55);border-radius:12px;box-shadow:0 18px 60px rgba(0,0,0,.5);display:flex;flex-direction:column;}',
  '.rt-modal-head{padding:12px 14px;border-bottom:1px solid var(--dsw-alias-border-l2,#30343b);display:flex;align-items:center;gap:8px;font-weight:650;position:sticky;top:0;z-index:2;background:var(--dsw-alias-bg-layer-1,#20242b);}',
  '.rt-modal-body{padding:12px 14px;display:flex;flex-direction:column;gap:10px;font-size:12px;overflow:auto;}',
  '.rt-modal-foot{min-height:48px;padding:8px 14px;border-top:1px solid var(--dsw-alias-border-l2,#30343b);display:flex;gap:6px;justify-content:flex-end;flex-wrap:wrap;align-items:center;position:sticky;bottom:0;z-index:2;background:var(--dsw-alias-bg-layer-1,#20242b);}',
  '.rt-approval{border:1px solid color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 45%,transparent);background:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 7%,transparent);border-radius:8px;padding:10px;display:flex;flex-direction:column;gap:7px;}',
  '.rt-approval.denied{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 40%,transparent);background:transparent;}',
  '.rt-list{display:flex;flex-direction:column;gap:6px;}',
  '.rt-item{border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:8px;padding:7px 8px;background:var(--dsw-alias-bg-layer-1,#1d2026);}',
  '.rt-item.click{cursor:pointer;}',
  '.rt-item.click:hover{border-color:var(--dsw-alias-border-l2,#464b55);}',
  '.rt-divider{height:1px;background:var(--dsw-alias-border-l1,#30343b);margin:2px 0;}',
  '.rt-toggle{display:inline-flex;border:1px solid var(--dsw-alias-border-l1,#30343b);border-radius:7px;overflow:hidden;}',
  '.rt-toggle button{border:0;background:transparent;color:var(--dsw-alias-label-secondary,#9aa0aa);padding:4px 8px;font-size:11.5px;cursor:pointer;}',
  '.rt-toggle button[aria-pressed="true"]{background:var(--dsw-alias-bg-layer-2,#252932);color:var(--dsw-alias-label-primary,#e6e6e6);}',
  '.rt-dropzone{border:1px dashed var(--dsw-alias-border-l2,#464b55);border-radius:7px;padding:10px;text-align:center;font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '.rt-link{color:var(--dsw-alias-link,var(--rt-accent));text-decoration:none;}',
  '.rt-link:hover{text-decoration:underline;}',
  '.rt-dim{color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '.rt-warn{color:var(--rt-warn-text);}',
  '.rt-err{color:var(--rt-err-text);}',
  '.rt-ok{color:var(--rt-ok-text);}',
  '.rt-scope-line{font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
  '.rt-narrow-phases{display:none;align-items:center;gap:6px;min-width:0;padding:6px 10px 0;}',
  '.rt-narrow-phases .rt-select{flex:1 1 auto;width:auto;min-width:0;}',
  '.rt-stats{display:flex;align-items:center;gap:5px;flex-wrap:wrap;min-width:0;}',
  '.rt-progress-row{display:flex;align-items:center;gap:8px;min-width:0;}',
  '.rt-progress-label{font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);white-space:nowrap;}',
  '.rt-progress-value{font-size:11.5px;font-variant-numeric:tabular-nums;min-width:34px;text-align:right;}',
  '.rt-root ::-webkit-scrollbar{width:8px;height:8px;}',
  '.rt-root ::-webkit-scrollbar-thumb{background:var(--dsw-alias-border-l2,#464b55);border-radius:8px;}',
  '@media (prefers-reduced-motion: reduce){.rt-root *{transition:none!important;animation:none!important;scroll-behavior:auto!important}}',
  '@keyframes rt-slide-in{from{opacity:0;transform:translateX(12px)}to{opacity:1;transform:none}}',
  '@keyframes rt-fade-in{from{opacity:0}to{opacity:1}}',
  '@keyframes rt-pop-in{from{opacity:0;transform:translateY(4px) scale(.99)}to{opacity:1;transform:none}}',
  '@keyframes rt-pulse{0%,100%{opacity:1}50%{opacity:.45}}',
  '.rt-overlay{animation:rt-fade-in 160ms ease-out;}',
  '.rt-modal-wrap{animation:rt-fade-in 160ms ease-out;}',
  '.rt-modal{animation:rt-pop-in 160ms cubic-bezier(.2,0,0,1);}',
  '.rt-toolbar{flex-wrap:wrap!important;overflow:visible;padding-bottom:0;}',
  '.rt-toolbar>*{flex:0 0 auto;max-width:100%;}',
  '.rt-tabs{scrollbar-width:none;mask-image:linear-gradient(90deg,var(--dsw-alias-label-primary,#000) calc(100% - 14px),transparent);padding-right:14px;}',
  '.rt-item,.rt-card{transition:border-color 140ms ease,background-color 140ms ease,box-shadow 160ms ease;}',
  '.rt-item:hover,.rt-card:hover{border-color:color-mix(in srgb,var(--dsw-alias-brand-primary,#7aa2ff) 28%,var(--dsw-alias-border-l2,#30343b));}',
  '.rt-root button:focus-visible,.rt-root a:focus-visible,.rt-root summary:focus-visible,.rt-root [role="tab"]:focus-visible,.rt-root .rt-tab:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#7aa2ff);outline-offset:2px;}',
  '.rt-dim{font-size:max(11.5px,.72rem);}',
  /* Legacy inline metadata used 10-11px in older drawers; raise it without editing each module. */
  '.rt-root [style*="font-size:10.5px"],.rt-root [style*="font-size: 10.5px"],.rt-root [style*="font-size:10px"],.rt-root [style*="font-size: 10px"],.rt-root [style*="font-size:11px"],.rt-root [style*="font-size: 11px"]{font-size:11.5px!important;}',
  '.rt-sev{font-weight:700;letter-spacing:.02em;}',
  '.rt-running-dot{animation:rt-pulse 1.2s ease-in-out 2;}',
  '.rt-mono,.rt-code,code{overflow-wrap:anywhere;word-break:break-word;min-width:0}',
  /* 820 px and below: primary keeps its label, secondary actions move into the
     overflow menu and the phase rail narrows to a single line. */
  '@container rt-root (max-width: 820px){.rt-toolbar-secondary{display:none!important}.rt-more{display:block}.rt-team-cards{grid-template-columns:repeat(2,minmax(0,1fr))}.rt-team-budget{grid-template-columns:minmax(50px,60px) minmax(32px,1fr) auto}.rt-toolbar .rt-toolbar-action{min-width:32px;min-height:32px;justify-content:center}.rt-toolbar .rt-toolbar-action .rt-btn-label{display:none}.rt-toolbar .rt-more-trigger .rt-btn-label{display:inline;font-size:11px}.rt-toolbar .rt-toolbar-mode .rt-btn-label{display:inline;font-size:11px;font-weight:700}}',
  '@container rt-main (max-width: 819px){.rt-phasebar{width:150px}}',
  '@container rt-main (min-width: 681px) and (max-width: 819px){.rt-phasebar{width:160px}.rt-phase-meta{font-size:11.5px}}',
  '@container rt-main (max-width: 680px){.rt-phase-meta{display:none}}',
  '@container rt-main (max-width: 520px){.rt-phasebar{display:none!important}.rt-narrow-phases{display:flex!important}.rt-content{width:100%}}',
  /* 600 px and below: primary uses its short label, the mode stays readable and
     the overflow trigger keeps a visible "···" glyph. */
  '@container rt-root (max-width: 599px){.rt-toolbar .rt-toolbar-primary .rt-label-full{display:none}.rt-toolbar .rt-toolbar-primary .rt-label-compact{display:inline}.rt-toolbar .rt-btn.sm,.rt-more-trigger{min-width:36px;min-height:36px;justify-content:center}.rt-tabs{padding:5px 8px 0}.rt-tab{padding:7px 8px}.rt-header{padding:9px 10px;gap:6px}.rt-title{font-size:14px}.rt-progress-label{display:none}}',
  '@container rt-root (max-width: 560px){.rt-drawer{width:100%;max-width:100%;border-left:0}.rt-drawer-head{padding:7px 10px}.rt-drawer-body{padding:9px 10px}.rt-overlay .rt-modal{width:100%}}',
  '@container rt-root (max-width: 420px){.rt-header{padding:8px 9px}.rt-team-cards{grid-template-columns:1fr}.rt-team-head{padding:7px 8px}.rt-team-section{padding:8px}.rt-team-budget{grid-template-columns:52px minmax(30px,1fr) auto}.rt-grid2{grid-template-columns:1fr}.rt-kv{grid-template-columns:minmax(66px,88px) minmax(0,1fr)}.rt-status-strip{padding:0 7px;gap:5px}.rt-status-strip .rt-phase-chip,.rt-strip-note{display:none}.rt-progress-value{min-width:28px}.rt-banner{font-size:11.5px;padding:4px 8px}.rt-tab{padding:7px 7px}}',
  '@media (max-width:560px){.rt-drawer{width:100vw;max-width:100vw;border-left:0}.rt-drawer-body{padding:8px 10px}}',
  '.rt-osint{position:relative;display:flex;flex-direction:column;flex:1 1 auto;min-height:0;min-width:0;color:var(--dsw-alias-label-primary,currentColor);font:inherit;font-size:12px}',
  '.rt-osint-head{display:flex;align-items:flex-start;gap:8px;flex-wrap:wrap;padding:9px 10px 7px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.22));flex:none;min-width:0}',
  '.rt-osint-head-main{display:flex;flex-direction:column;gap:2px;min-width:0;flex:1 1 240px}',
  '.rt-osint-title{display:flex;align-items:center;gap:6px;min-width:0;font-size:13px;font-weight:650}',
  '.rt-osint-title svg{color:var(--rt-accent,var(--dsw-alias-state-business-primary,#3b82f6));flex:none}',
  '.rt-osint-subtitle{margin:0;font-size:11px;line-height:1.45;color:var(--dsw-alias-label-secondary,currentColor);overflow-wrap:anywhere}',
  '.rt-osint-head-actions{display:flex;align-items:center;gap:4px;flex-wrap:wrap}',
  '.rt-osint-toolbar{display:flex;align-items:center;gap:6px;flex-wrap:wrap;padding:7px 10px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.18));flex:none;min-width:0}',
  '.rt-osint-filters{display:flex;align-items:center;gap:3px;flex-wrap:wrap;min-width:0}',
  '.rt-osint-filter{appearance:none;-webkit-appearance:none;border:1px solid transparent;background:transparent;color:var(--dsw-alias-label-secondary,currentColor);border-radius:999px;padding:2px 8px;font:inherit;font-size:11.5px;line-height:1.5;cursor:pointer;white-space:nowrap;transition:background .14s ease,color .14s ease,border-color .14s ease}',
  '.rt-osint-filter:hover{background:var(--dsw-alias-interactive-bg-hover,rgba(127,127,127,.12));color:var(--dsw-alias-label-primary,currentColor)}',
  '.rt-osint-filter[aria-pressed="true"]{border-color:var(--dsw-alias-border-l2,rgba(127,127,127,.32));background:var(--dsw-alias-bg-layer-2,rgba(127,127,127,.14));color:var(--dsw-alias-label-primary,currentColor);font-weight:600}',
  '.rt-osint-filter:focus-visible{outline:2px solid var(--rt-accent,var(--dsw-alias-brand-primary,#4f8cff));outline-offset:1px}',
  '.rt-osint-search{flex:1 1 170px;min-width:120px;max-width:320px}',
  '.rt-osint-stats{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:5px 10px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.16));font-size:11.5px;color:var(--dsw-alias-label-secondary,currentColor);flex:none;min-width:0}',
  '.rt-osint-stats b{color:var(--dsw-alias-label-primary,currentColor);font-variant-numeric:tabular-nums;font-weight:650}',
  '.rt-osint-stats-sep{width:1px;height:10px;background:var(--dsw-alias-border-l1,rgba(127,127,127,.34))}',
  '.rt-osint-body{position:relative;display:flex;flex:1 1 auto;min-height:0;overflow:hidden}',
  '.rt-osint-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(216px,1fr));gap:7px;padding:9px;overflow:auto;align-content:start;flex:1 1 auto;min-width:0}',
  '.rt-osint-card{position:relative;display:flex;flex-direction:column;gap:5px;min-width:0;text-align:left;font:inherit;font-size:12px;color:inherit;background:var(--dsw-alias-card-fill,var(--dsw-alias-bg-layer-1,rgba(127,127,127,.08)));border:1px solid var(--dsw-alias-border-l2,rgba(127,127,127,.3));border-left:3px solid var(--rt-osint-kind,var(--rt-accent));border-radius:10px;padding:8px 9px 7px;cursor:pointer;transition:border-color .14s ease,background .14s ease,box-shadow .14s ease}',
  '.rt-osint-card:hover{border-color:var(--dsw-alias-border-l3,rgba(127,127,127,.5));background:var(--dsw-alias-card-fill-hover,var(--dsw-alias-bg-layer-2,rgba(127,127,127,.14)))}',
  '.rt-osint-card:focus-visible{outline:2px solid var(--rt-accent,var(--dsw-alias-brand-primary,#4f8cff));outline-offset:2px}',
  '.rt-osint-card[data-selected="true"]{border-color:var(--rt-accent);box-shadow:inset 0 0 0 1px color-mix(in srgb,var(--rt-accent) 50%,transparent),0 6px 16px rgba(0,0,0,.18)}',
  '.rt-osint-card-head{display:flex;align-items:center;gap:5px;min-width:0}',
  '.rt-osint-kind{display:inline-flex;align-items:center;gap:4px;padding:1px 6px;border-radius:999px;border:1px solid var(--rt-osint-kind,var(--rt-accent));color:var(--dsw-alias-label-primary,currentColor);font-size:11.5px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;white-space:nowrap;flex:none}',
  '.rt-osint-kind-dot{width:5px;height:5px;border-radius:50%;background:var(--rt-osint-kind,var(--rt-accent));flex:none}',
  '.rt-osint-card-conf{margin-left:auto;font-size:11.5px;color:var(--dsw-alias-label-secondary,currentColor);font-variant-numeric:tabular-nums;white-space:nowrap}',
  '.rt-osint-target{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;font-weight:650;line-height:1.35;overflow-wrap:anywhere;word-break:break-word;min-width:0;color:var(--dsw-alias-label-primary,currentColor)}',
  '.rt-osint-card-facts{display:flex;align-items:center;gap:4px;flex-wrap:wrap;min-width:0;font-size:11.5px;color:var(--dsw-alias-label-secondary,currentColor)}',
  '.rt-osint-card-facts span{display:inline-flex;align-items:center;max-width:100%;padding:1px 6px;border-radius:999px;border:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.25));background:var(--dsw-alias-bg-layer-1,rgba(127,127,127,.08));overflow-wrap:anywhere;word-break:break-word}',
  '.rt-osint-rep{display:flex;align-items:center;gap:4px;flex-wrap:wrap;min-width:0;font-size:11.5px}',
  '.rt-osint-rep-item{display:inline-flex;align-items:center;gap:3px;padding:1px 6px;border-radius:5px;border:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.24));background:var(--dsw-alias-bg-layer-1,rgba(127,127,127,.08));white-space:nowrap;color:var(--dsw-alias-label-secondary,currentColor)}',
  '.rt-osint-rep-item b{color:var(--dsw-alias-label-primary,currentColor);font-weight:650}',
  '.rt-osint-rep-item[data-tone="danger"]{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 45%,transparent);background:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 10%,transparent)}',
  '.rt-osint-rep-item[data-tone="warn"]{border-color:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 45%,transparent);background:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 10%,transparent)}',
  '.rt-osint-card-foot{display:flex;align-items:center;justify-content:space-between;gap:6px;min-width:0;font-size:11.5px;color:var(--dsw-alias-label-tertiary,currentColor)}',
  '.rt-osint-card-sources{display:inline-flex;align-items:center;gap:3px;min-width:0;overflow-wrap:anywhere}',
  '.rt-osint-card-time{white-space:nowrap;flex:none}',
  '.rt-osint-card-relations{display:inline-flex;align-items:center;gap:3px;white-space:nowrap}',
  '.rt-osint-empty{display:flex;flex-direction:column;align-items:center;justify-content:flex-start;gap:8px;padding:30px 20px;text-align:center;overflow:auto;flex:1 1 auto;min-height:0}',
  '.rt-osint-empty-icon{display:flex;align-items:center;justify-content:center;width:46px;height:46px;border-radius:50%;border:1px dashed var(--dsw-alias-border-l2,rgba(127,127,127,.4));color:var(--dsw-alias-label-tertiary,currentColor)}',
  '.rt-osint-empty-title{font-size:13.5px;font-weight:600}',
  '.rt-osint-empty-hint{margin:0;max-width:400px;font-size:11.5px;line-height:1.5;color:var(--dsw-alias-label-secondary,currentColor)}',
  '.rt-osint-empty-note{margin:0;font-size:11px;color:var(--dsw-alias-label-tertiary,currentColor)}',
  '.rt-osint-lookups{width:100%;max-width:520px;margin-top:6px;text-align:left}',
  '.rt-osint-lookups-title{font-size:11.5px;font-weight:650;letter-spacing:.05em;text-transform:uppercase;color:var(--dsw-alias-label-tertiary,currentColor);margin-bottom:4px;text-align:left}',
  '.rt-osint-lookup{display:grid;grid-template-columns:minmax(60px,100px) minmax(0,1fr) auto;gap:6px;align-items:baseline;padding:3px 0;border-top:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.16));font-size:11px;min-width:0}',
  '.rt-osint-lookup-service{color:var(--dsw-alias-label-secondary,currentColor);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
  '.rt-osint-lookup-target{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:anywhere;word-break:break-word;min-width:0}',
  '.rt-osint-lookup-result{font-size:11.5px;white-space:nowrap}',
  '.rt-osint-no-match{padding:24px 16px;text-align:center;font-size:11.5px;color:var(--dsw-alias-label-secondary,currentColor);flex:1 1 auto}',
  '.rt-osint-detail{position:absolute;top:0;right:0;bottom:0;width:344px;max-width:calc(100% - 8px);display:flex;flex-direction:column;z-index:8;overflow:hidden;background:var(--dsw-alias-bg-layer-1,var(--dsw-alias-bg-base,#16181d));border-left:1px solid var(--dsw-alias-border-l2,rgba(127,127,127,.3));box-shadow:-14px 0 32px rgba(0,0,0,.22);color:var(--dsw-alias-label-primary,currentColor);font:inherit;font-size:12px}',
  '.rt-osint-detail-head{display:flex;align-items:center;gap:7px;padding:9px 8px 9px 11px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.22));min-width:0}',
  '.rt-osint-detail-head .rt-osint-kind{flex:none}',
  '.rt-osint-detail-close{margin-left:auto;width:28px;height:28px;border-radius:7px;border:1px solid transparent;background:transparent;color:inherit;font:inherit;font-size:16px;line-height:1;display:inline-flex;align-items:center;justify-content:center;cursor:pointer;flex:none}',
  '.rt-osint-detail-close:hover{background:var(--dsw-alias-interactive-bg-hover,rgba(127,127,127,.16))}',
  '.rt-osint-detail-close:focus-visible{outline:2px solid var(--rt-accent);outline-offset:1px}',
  '.rt-osint-detail-body{flex:1 1 auto;min-height:0;overflow:auto;padding:10px 11px 20px;display:flex;flex-direction:column;gap:9px}',
  '.rt-osint-detail-target{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;font-weight:650;line-height:1.35;overflow-wrap:anywhere;word-break:break-word;margin:0}',
  '.rt-osint-detail-meta{display:flex;align-items:center;gap:7px;flex-wrap:wrap;font-size:11.5px;color:var(--dsw-alias-label-secondary,currentColor);min-width:0}',
  '.rt-osint-section{display:flex;flex-direction:column;gap:5px;border-top:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.18));padding-top:8px;min-width:0}',
  '.rt-osint-section-title{font-size:11.5px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--dsw-alias-label-tertiary,currentColor)}',
  '.rt-osint-rows{display:flex;flex-direction:column;gap:4px;min-width:0}',
  '.rt-osint-row{display:grid;grid-template-columns:minmax(78px,102px) minmax(0,1fr);gap:8px;align-items:baseline;min-width:0}',
  '.rt-osint-row-label{font-size:11.5px;letter-spacing:.03em;text-transform:uppercase;color:var(--dsw-alias-label-secondary,currentColor);white-space:normal;overflow-wrap:anywhere;line-height:1.35}',
  '.rt-osint-row-value{font-size:11.5px;overflow-wrap:anywhere;word-break:break-word;min-width:0}',
  '.rt-osint-chips{display:flex;align-items:center;gap:4px;flex-wrap:wrap;min-width:0}',
  '.rt-osint-chip{display:inline-flex;align-items:center;max-width:100%;padding:1px 6px;border-radius:999px;border:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.25));background:var(--dsw-alias-bg-layer-1,rgba(127,127,127,.08));font-size:11.5px;overflow-wrap:anywhere;word-break:break-word}',
  '.rt-osint-rep-row{display:flex;align-items:center;gap:4px;flex-wrap:wrap;min-width:0}',
  '.rt-osint-source{display:flex;align-items:center;gap:5px;min-width:0;font-size:11px;padding:2px 0}',
  '.rt-osint-source a{color:var(--dsw-alias-link,var(--rt-accent));text-decoration:none;overflow-wrap:anywhere}',
  '.rt-osint-source a:hover{text-decoration:underline}',
  '.rt-osint-source-name{font-weight:600;flex:0 0 auto}',
  '.rt-osint-source-time{color:var(--dsw-alias-label-tertiary,currentColor);font-size:11.5px;white-space:nowrap}',
  '.rt-osint-rel{display:flex;align-items:center;gap:5px;width:100%;min-width:0;padding:4px 5px;border:1px solid transparent;border-radius:6px;background:transparent;color:inherit;font:inherit;font-size:11px;text-align:left;overflow-wrap:anywhere}',
  'button.rt-osint-rel{cursor:pointer;transition:background .14s ease,border-color .14s ease}',
  'button.rt-osint-rel:hover{background:var(--dsw-alias-interactive-bg-hover,rgba(127,127,127,.12));border-color:var(--dsw-alias-border-l1,rgba(127,127,127,.24))}',
  'button.rt-osint-rel:focus-visible{outline:2px solid var(--rt-accent);outline-offset:1px}',
  '.rt-osint-rel-type{font-size:11.5px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--dsw-alias-label-tertiary,currentColor);flex:0 0 auto}',
  '.rt-osint-rel-title{min-width:0;overflow-wrap:anywhere}',
  '.rt-osint-attribute{display:flex;flex-direction:column;gap:1px;min-width:0;font-size:11px}',
  '.rt-osint-attribute-label{font-size:11.5px;color:var(--dsw-alias-label-secondary,currentColor);overflow-wrap:anywhere}',
  '.rt-osint-attribute-value{overflow-wrap:anywhere;word-break:break-word}',
  '.rt-osint-details{border-top:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.18));padding-top:7px}',
  '.rt-osint-details summary{cursor:pointer;font-size:11.5px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--dsw-alias-label-tertiary,currentColor)}',
  '.rt-osint-details summary:hover{color:var(--dsw-alias-label-primary,currentColor)}',
  '.rt-osint-pre{margin:0;padding:7px 8px;border-radius:7px;border:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.22));background:var(--dsw-alias-markdown-code-block,rgba(127,127,127,.08));color:var(--dsw-alias-label-primary,currentColor);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;line-height:1.5;white-space:pre-wrap;word-break:break-word;max-height:260px;overflow:auto}',
  '@container rt-root (max-width: 620px){.rt-osint-grid{grid-template-columns:repeat(auto-fill,minmax(190px,1fr));padding:8px}.rt-osint-detail{width:100%;max-width:100%;border-left:0}.rt-osint-head,.rt-osint-toolbar,.rt-osint-stats{padding-left:8px;padding-right:8px}.rt-osint-row{grid-template-columns:minmax(70px,88px) minmax(0,1fr)}}',
  '@container rt-root (max-width: 420px){.rt-osint-grid{grid-template-columns:1fr}.rt-osint-search{flex:1 1 100%;max-width:none}.rt-osint-lookup{grid-template-columns:minmax(54px,84px) minmax(0,1fr);row-gap:1px}.rt-osint-lookup-result{grid-column:2;font-size:11.5px}.rt-osint-head-actions{width:100%}.rt-osint-stats{gap:6px}.rt-osint-detail-body{padding:9px 9px 16px}}',
  '@media (prefers-reduced-motion:reduce){.rt-osint *{transition:none!important;animation:none!important}}'

].join('\n')

/* -------------------------------- primitives ------------------------------ */

RT.StyleTag = function () {
  return React.createElement('style', { 'data-redteam-styles': 'true' }, RT.css)
}

RT.Btn = function (props) {
  var cls = 'rt-btn' + (props.variant ? ' ' + props.variant : '') + (props.size === 'sm' ? ' sm' : '') + (props.icon ? ' icon' : '') + (props.className ? ' ' + props.className : '')
  return React.createElement(
    'button',
    {
      type: 'button',
      className: cls,
      onClick: props.onClick,
      disabled: props.disabled,
      title: props.title,
      'aria-label': props.ariaLabel || props.title,
      'aria-expanded': props.ariaExpanded,
      'aria-haspopup': props.ariaHasPopup,
      style: props.style,
    },
    props.children,
  )
}

RT.Icon = function (props) {
  var name = props.name
  var size = props.size || 14
  var paths = RT.icons[name] || RT.icons.dot
  return React.createElement(
    'svg',
    {
      width: size, height: size, viewBox: '0 0 16 16', fill: 'none',
      'aria-hidden': true, style: { flex: 'none', display: 'block' },
    },
    paths.map(function (path, index) {
      return React.createElement(path.tag || 'path', Object.assign({ key: index }, path.attrs))
    }),
  )
}

RT.icons = {
  dot: [{ attrs: { d: 'M8 7a1 1 0 1 0 0 2 1 1 0 0 0 0-2z', fill: 'currentColor' } }],
  play: [{ attrs: { d: 'M5 3.5v9l7-4.5-7-4.5z', fill: 'currentColor' } }],
  check: [{ attrs: { d: 'M3 8.5l3 3 7-7', stroke: 'currentColor', strokeWidth: '1.6', strokeLinecap: 'round', strokeLinejoin: 'round' } }],
  x: [{ attrs: { d: 'M4 4l8 8M12 4l-8 8', stroke: 'currentColor', strokeWidth: '1.5', strokeLinecap: 'round' } }],
  shield: [{ attrs: { d: 'M8 1.8l5 2v4.1c0 3-2.1 5.4-5 6.3-2.9-.9-5-3.3-5-6.3V3.8l5-2z', stroke: 'currentColor', strokeWidth: '1.3' } }],
  bolt: [{ attrs: { d: 'M9 1.5L3.5 9H7l-1 5.5L12.5 7H9l0-5.5z', fill: 'currentColor' } }],
  graph: [{ attrs: { d: 'M2.5 12.5V3.5M2.5 12.5h11', stroke: 'currentColor', strokeWidth: '1.2' } }, { attrs: { d: 'M4.5 9l2.5-3 2.5 2 3-4', stroke: 'currentColor', strokeWidth: '1.4', 'fill': 'none' } }],
  list: [{ attrs: { d: 'M5 4h8M5 8h8M5 12h8M2.5 4h.01M2.5 8h.01M2.5 12h.01', stroke: 'currentColor', strokeWidth: '1.4', strokeLinecap: 'round' } }],
  globe: [{ attrs: { cx: '8', cy: '8', r: '6', stroke: 'currentColor', strokeWidth: '1.2' } }, { attrs: { d: 'M2 8h12M8 2c2 2.5 2 9.5 0 12M8 2c-2 2.5-2 9.5 0 12', stroke: 'currentColor', strokeWidth: '1' } }],
  book: [{ attrs: { d: 'M3 2.5h7a2 2 0 0 1 2 2v9H5a2 2 0 0 1-2-2v-9z', stroke: 'currentColor', strokeWidth: '1.2' } }, { attrs: { d: 'M5 5h5M5 7.5h5', stroke: 'currentColor', strokeWidth: '1' } }],
  folder: [{ attrs: { d: 'M2 4.5A1.5 1.5 0 0 1 3.5 3h3l1.5 2h4.5A1.5 1.5 0 0 1 14 6.5v6A1.5 1.5 0 0 1 12.5 14h-9A1.5 1.5 0 0 1 2 12.5v-8z', stroke: 'currentColor', strokeWidth: '1.2' } }],
  file: [{ attrs: { d: 'M4 1.8h5l3 3v9.4H4V1.8z', stroke: 'currentColor', strokeWidth: '1.2' } }, { attrs: { d: 'M9 1.8v3.4h3.4', stroke: 'currentColor', strokeWidth: '1.2' } }],
  download: [{ attrs: { d: 'M8 2v8m0 0l3-3m-3 3L5 7M3 13h10', stroke: 'currentColor', strokeWidth: '1.4', strokeLinecap: 'round' } }],
  refresh: [{ attrs: { d: 'M13 8a5 5 0 1 1-1.5-3.5M13 2v3.5h-3.5', stroke: 'currentColor', strokeWidth: '1.3', strokeLinecap: 'round' } }],
  chevron: [{ attrs: { d: 'M6 4l4 4-4 4', stroke: 'currentColor', strokeWidth: '1.4', strokeLinecap: 'round' } }],
  copy: [{ attrs: { d: 'M5.5 5.5h7v7h-7z', stroke: 'currentColor', strokeWidth: '1.2' } }, { attrs: { d: 'M3.5 10.5v-7h7', stroke: 'currentColor', strokeWidth: '1.2' } }],
  upload: [{ attrs: { d: 'M8 13V5m0 0L5 8m3-3l3 3M3 2.5h10', stroke: 'currentColor', strokeWidth: '1.3', strokeLinecap: 'round' } }],
  stop: [{ attrs: { d: 'M4.5 4.5h7v7h-7z', fill: 'currentColor' } }],
  users: [
    { attrs: { cx: '5.5', cy: '5.5', r: '2.2', stroke: 'currentColor', strokeWidth: '1.2' } },
    { attrs: { d: 'M1.8 13.2c.4-2.3 1.9-3.5 3.7-3.5s3.3 1.2 3.7 3.5', stroke: 'currentColor', strokeWidth: '1.2', fill: 'none' } },
    { attrs: { cx: '11', cy: '5', r: '1.8', stroke: 'currentColor', strokeWidth: '1.1' } },
    { attrs: { d: 'M9.6 12.9c.3-1.9 1.4-2.9 2.8-2.9 1.3 0 2.3 1 2.6 2.9', stroke: 'currentColor', strokeWidth: '1.1', fill: 'none' } },
  ],
  more: [
    { tag: 'circle', attrs: { cx: '3', cy: '8', r: '1.25', fill: 'currentColor', stroke: 'none' } },
    { tag: 'circle', attrs: { cx: '8', cy: '8', r: '1.25', fill: 'currentColor', stroke: 'none' } },
    { tag: 'circle', attrs: { cx: '13', cy: '8', r: '1.25', fill: 'currentColor', stroke: 'none' } },
  ],
}

RT.Badge = function (props) {
  return React.createElement('span', { className: 'rt-badge ' + (props.tone || 'neutral'), title: props.title }, props.children)
}

RT.Progress = function (props) {
  var value = Math.max(0, Math.min(100, Number(props.value) || 0))
  return React.createElement('div', {
    className: 'rt-progress',
    role: 'progressbar',
    'aria-valuemin': 0,
    'aria-valuemax': 100,
    'aria-valuenow': Math.round(value),
    title: props.title || value + '%',
  }, React.createElement('span', { style: { width: value + '%' } }))
}

RT.Empty = function (props) {
  var action = props.action
  return React.createElement('div', { className: 'rt-empty' },
    props.icon ? React.createElement(RT.Icon, { name: props.icon, size: 22 }) : null,
    React.createElement('strong', null, props.title || ''),
    props.hint ? React.createElement('span', null, props.hint) : null,
    action && action.label
      ? React.createElement(RT.Btn, {
        size: 'sm',
        variant: action.variant || 'default',
        onClick: action.onClick,
        title: action.label,
      }, action.label)
      : null,
    props.children || null,
  )
}

RT.KV = function (props) {
  var rows = props.rows || []
  return React.createElement('dl', { className: 'rt-kv' },
    rows.map(function (row, index) {
      return React.createElement(React.Fragment, { key: index },
        React.createElement('dt', null, row[0]),
        React.createElement('dd', null, row[1] === undefined || row[1] === null || row[1] === '' ? '—' : row[1]),
      )
    }),
  )
}

RT.ErrorBoundary = class RedTeamErrorBoundary extends RT.React.Component {
  constructor(props) {
    super(props)
    this.state = { error: null }
    this.retry = this.retry.bind(this)
  }

  static getDerivedStateFromError(error) {
    return { error }
  }

  componentDidCatch(error, info) {
    try {
      console.error('[dsh-redteam] tab render failed', error, info && info.componentStack)
    } catch (e) { /* console may be unavailable */ }
  }

  retry() {
    this.setState({ error: null })
  }

  render() {
    if (!this.state.error) return this.props.children
    var lang = this.props.lang || RT.lang
    return RT.h('div', { className: 'rt-empty', role: 'alert' },
      RT.h('strong', null, RT.t(lang, 'error.boundaryTitle')),
      RT.h('span', null, RT.t(lang, 'error.boundaryBody')),
      RT.h('pre', { className: 'rt-code', style: { maxHeight: 120, maxWidth: '100%' } },
        String(this.state.error && this.state.error.message || this.state.error).slice(0, 300)),
      RT.h(RT.Btn, { size: 'sm', onClick: this.retry }, RT.t(lang, 'common.retry')),
    )
  }
}

RT.Modal = function (props) {
  var React = RT.React
  var frameRef = React.useRef(null)
  var closeRef = React.useRef(props.onClose)
  closeRef.current = props.onClose
  React.useEffect(function () {
    var frame = frameRef.current
    var previous = typeof document !== 'undefined' ? document.activeElement : null
    function focusables() {
      if (!frame) return []
      return Array.prototype.slice.call(frame.querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'))
    }
    var first = focusables()[0]
    if (first && typeof first.focus === 'function') first.focus()
    function onKey(event) {
      if (event.key === 'Escape' && closeRef.current) { closeRef.current(); return }
      if (event.key !== 'Tab') return
      var items = focusables()
      if (items.length === 0) return
      var index = items.indexOf(document.activeElement)
      if (event.shiftKey && (index <= 0)) { event.preventDefault(); items[items.length - 1].focus() }
      else if (!event.shiftKey && index === items.length - 1) { event.preventDefault(); items[0].focus() }
    }
    document.addEventListener('keydown', onKey)
    return function () {
      document.removeEventListener('keydown', onKey)
      if (previous && typeof previous.focus === 'function') { try { previous.focus() } catch (e) { /* removed */ } }
    }
  }, [])
  return React.createElement('div', {
    className: 'rt-modal-wrap',
    role: 'dialog',
    'aria-modal': 'true',
    'aria-label': props.title,
    onMouseDown: function (event) { if (event.target === event.currentTarget && props.onClose) props.onClose() },
  },
    React.createElement('div', { className: 'rt-modal', ref: frameRef, style: props.width ? { width: 'min(' + props.width + 'px, 100%)' } : undefined },
      React.createElement('div', { className: 'rt-modal-head' },
        React.createElement('span', { className: 'rt-spacer' }, props.title),
        props.onClose ? React.createElement(RT.Btn, { size: 'sm', variant: 'ghost', onClick: props.onClose, title: RT.t(RT.lang, 'common.close') }, React.createElement(RT.Icon, { name: 'x' })) : null,
      ),
      React.createElement('div', { className: 'rt-modal-body' }, props.children),
      props.footer ? React.createElement('div', { className: 'rt-modal-foot' }, props.footer) : null,
    ),
  )
}

RT.Drawer = function (props) {
  var React = RT.React
  var closeRef = React.useRef(props.onClose)
  var frameRef = React.useRef(null)
  closeRef.current = props.onClose
  React.useEffect(function () {
    if (typeof document === 'undefined') return undefined
    var previous = document.activeElement
    function focusables() {
      var root = frameRef.current
      if (!root) return []
      return Array.prototype.slice.call(root.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])'))
        .filter(function (node) { return node.offsetParent !== null || node === document.activeElement })
    }
    function onKey(event) {
      if (event.key === 'Escape' && closeRef.current) { event.preventDefault(); closeRef.current(); return }
      if (event.key !== 'Tab') return
      var nodes = focusables()
      if (!nodes.length) return
      var first = nodes[0]
      var last = nodes[nodes.length - 1]
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus() }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus() }
    }
    var nodes = focusables()
    if (nodes.length) { try { nodes[0].focus() } catch (e) { /* best effort */ } }
    document.addEventListener('keydown', onKey)
    return function () {
      document.removeEventListener('keydown', onKey)
      if (previous && typeof previous.focus === 'function') { try { previous.focus() } catch (e) { /* removed */ } }
    }
  }, [])
  return React.createElement('div', { className: 'rt-overlay', onMouseDown: function (event) { if (event.target === event.currentTarget && props.onClose) props.onClose() } },
    React.createElement('div', { className: 'rt-drawer', ref: frameRef, role: 'dialog', 'aria-modal': 'true', 'aria-label': props.title },
      React.createElement('div', { className: 'rt-drawer-head' },
        props.icon ? React.createElement(RT.Icon, { name: props.icon, size: 16 }) : null,
        React.createElement('span', { className: 'rt-spacer' }, React.createElement('strong', null, props.title)),
        props.actions || null,
        React.createElement(RT.Btn, { size: 'sm', variant: 'ghost', onClick: props.onClose, title: RT.t(RT.lang, 'common.close') }, React.createElement(RT.Icon, { name: 'x' })),
      ),
      React.createElement('div', { className: 'rt-drawer-body' }, props.children),
      props.footer ? React.createElement('div', { className: 'rt-modal-foot' }, props.footer) : null,
    ),
  )
}

RT.Field = function (props) {
  return React.createElement('label', { className: 'rt-field' },
    React.createElement('span', null, props.label),
    props.children,
  )
}

RT.Input = function (props) {
  return React.createElement('input', Object.assign({ className: 'rt-input', type: 'text', spellCheck: false }, props))
}

RT.Textarea = function (props) {
  return React.createElement('textarea', Object.assign({ className: 'rt-textarea', spellCheck: false }, props))
}

RT.Select = function (props) {
  return React.createElement('select', Object.assign({ className: 'rt-select' }, props), props.children)
}

RT.Toggle = function (props) {
  var options = props.options || []
  return React.createElement('div', { className: 'rt-toggle', role: 'group', 'aria-label': props.label },
    options.map(function (option) {
      return React.createElement('button', {
        key: option.value,
        type: 'button',
        'aria-pressed': props.value === option.value,
        onClick: function () { props.onChange(option.value) },
        title: option.title,
      }, option.label)
    }),
  )
}

RT.Sev = function (props) {
  var severity = props.severity || 'info'
  return React.createElement('span', { className: 'rt-sev', style: { color: RT.severityTextVar(severity) } },
    React.createElement('span', { className: 'rt-dot', style: { background: RT.severityVar(severity) } }),
    severity,
    props.score !== undefined && props.score !== null ? React.createElement('span', { className: 'rt-dim' }, ' ' + Number(props.score).toFixed(1)) : null,
  )
}

RT.useToast = function () {
  var hook = RT.React.useState(null)
  var toast = hook[0]
  var setToast = hook[1]
  var timer = RT.React.useRef(null)
  function show(next) {
    setToast(next)
    if (timer.current) clearTimeout(timer.current)
    timer.current = setTimeout(function () { setToast(null) }, 4200)
  }
  RT.React.useEffect(function () {
    return function () { if (timer.current) clearTimeout(timer.current) }
  }, [])
  return { toast: toast, show: show, clear: function () { setToast(null) } }
}

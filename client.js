/**
 * Red Team sidebar — generated client artifact.
 * Source: src-client/*.js built by scripts/build-client.mjs. Do not edit by hand.
 */
window.__ModuleLoader__.load({
  id: 'dsh-redteam',
  factory(require) {
    var React = require('react');
/* ===== 00-core.js ===== */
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
  'phase.group.active': 'In progress',
  'phase.group.blocked': 'Blocked',
  'phase.group.pending': 'Queued',
  'phase.group.completed': 'Completed',
  'phase.progress': '{done}/{total} closed',
  'phase.progressLabel': 'Phase progress',
  'phase.skippedCount': '{n} skipped',
  'phase.completedSummary': '{done} completed · {skipped} skipped',
  'phase.toolsShort': '{n} tools',
  'phase.findingsShort': '{n} findings',
  'phase.coverage': 'Coverage',
  'phase.coverageShort': 'cov {n}%',
  'phase.startedAt': 'Started',
  'phase.duration': 'Duration',
  'phase.empty': 'No phases loaded yet.',
  'phase.nextAction': 'Next action',
  'phase.nextNone': 'All phases closed',
  'phase.evidenceShort': 'evidence',
  'phase.assetsShort': 'assets',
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
  'activity.status.pending': 'not started',
  'activity.status.fail': 'failed',
  'activity.status.partial': 'partial',
  'activity.status.success': 'completed',
  'activity.status.expired': 'expired',
  'activity.status.skipped': 'skipped',
  'activity.status.done': 'completed',
  'activity.groups': 'Run state',
  'activity.group.planned': 'Planned / not started',
  'activity.group.running': 'Running',
  'activity.group.completed': 'Completed',
  'activity.group.failed': 'Failed / denied / killed / partial',
  'activity.groupBy': 'Group by',
  'activity.groupBy.none': 'State only',
  'activity.groupBy.phase': 'Phase',
  'activity.groupBy.target': 'Target',
  'activity.groupBy.tool': 'Tool',
  'activity.groupBy.worker': 'Worker',
  'activity.filter.state': 'State',
  'activity.filter.allStates': 'All states',
  'activity.state.planned': 'Planned',
  'activity.state.running': 'Running',
  'activity.state.completed': 'Completed',
  'activity.state.failed': 'Failed',
  'activity.count': '{n} run(s)',
  'activity.counts': '{planned} planned · {running} running · {completed} completed · {failed} failed',
  'activity.planned': 'Planned',
  'activity.planStep': 'Plan step',
  'activity.teamTask': 'Team task',
  'activity.plannedHint': 'Work queued in the plan or Team board; no tool has run yet.',
  'activity.expandGroup': 'Expand group',
  'activity.collapseGroup': 'Collapse group',
  'activity.noItems': 'Nothing in this group.',
  'activity.state.label': 'State',
  'activity.target': 'Target',
  'activity.source': 'Source',
  'activity.queued': 'queued',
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
  'findings.dimensions': 'Assessment dimensions',
  'findings.verification': 'Verification',
  'findings.exploitability': 'Exploitability',
  'findings.exploitation': 'Exploitation',
  'findings.verification.verified': 'verified',
  'findings.verification.unverified': 'unverified',
  'findings.exploitability.exploitable': 'exploitable',
  'findings.exploitability.not-exploitable': 'not exploitable',
  'findings.exploitability.unknown': 'unknown',
  'findings.exploitation.exploited': 'exploited',
  'findings.exploitation.not-exploited': 'not exploited',
  'findings.exploitation.attempted': 'attempted',
  'findings.exploitation.not-attempted': 'not attempted',
  'findings.filter.verification': 'Verification',
  'findings.filter.exploitability': 'Exploitability',
  'findings.filter.exploitation': 'Exploitation',
  'findings.filter.all': 'All',
  'findings.filter.reset': 'Reset filters',
  'findings.filter.empty': 'No findings match these filters.',
  'findings.legend': 'Status legend',
  'findings.legendHint': 'Three independent dimensions: verification, exploitability and exploitation result.',
  'findings.legend.verification.verified': 'Reproduced and backed by evidence.',
  'findings.legend.verification.unverified': 'Reported, not reproduced.',
  'findings.legend.exploitability.exploitable': 'An exploitation path is known.',
  'findings.legend.exploitability.not-exploitable': 'A path was ruled out.',
  'findings.legend.exploitability.unknown': 'Exploitability not assessed.',
  'findings.legend.exploitation.exploited': 'A successful exploitation was recorded.',
  'findings.legend.exploitation.not-exploited': 'Exploitation was tried and failed.',
  'findings.legend.exploitation.attempted': 'An attempt is in progress or inconclusive.',
  'findings.legend.exploitation.not-attempted': 'No exploitation attempt was made.',
  'findings.vector': 'CVSS vector',
  'findings.verify': 'Mark verified',
  'assets.title': 'Assets',
  'assets.empty': 'No assets recorded.',
  'assets.emptyHint': 'Start an engagement or let the agent enumerate the scope to populate assets.',
  'assets.kind': 'Kind',
  'assets.value': 'Asset',
  'assets.phase': 'Phase',
  'assets.detail': 'Detail',
  'assets.origin': 'Origin',
  'assets.origin.scope': 'Initial scope',
  'assets.origin.discovered': 'Discovered',
  'assets.origin.all': 'All origins',
  'assets.scopeBadge': 'Scope',
  'assets.discoveredBadge': 'Discovered',
  'assets.newBadge': 'New',
  'assets.newHint': 'Discovered recently',
  'assets.initial': 'Initial scope',
  'assets.counts': '{total} total · {scope} initial · {discovered} discovered · {new} new',
  'assets.firstSeen': 'First seen',
  'assets.lastSeen': 'Last seen',
  'assets.source': 'Source',
  'assets.fact': 'fact {id}',
  'assets.evidence': 'evidence {id}',
  'assets.noSource': 'no source recorded',
  'assets.kindAll': 'All kinds',
  'assets.sort': 'Sort',
  'assets.sort.newest': 'Newest first',
  'assets.sort.oldest': 'Oldest first',
  'assets.sort.name': 'Name',
  'assets.sort.kind': 'By kind',
  'assets.filterEmpty': 'No assets match these filters.',
  'assets.reset': 'Reset filters',
  'assets.newCount': '{n} new',
  'assets.node': 'Node',
  'assets.kindFilter': 'Filter by kind',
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
  'roe.accepted': 'Rules of Engagement accepted.',
  'roe.launchHint': 'Accept the Rules of Engagement to launch the agent for this engagement.',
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
  'scope.actions': 'Scope actions',
  'scope.saving': 'Saving…',
  'scope.saved': 'Scope saved.',
  'scope.savedDraft': 'Saved as a draft. No testing started.',
  'scope.savedActive': 'Scope updated for this engagement.',
  'scope.notSaved': 'not saved yet',
  'scope.lastSaved': 'Last saved',
  'scope.version': 'v{n}',
  'scope.unsaved': 'Unsaved changes',
  'scope.clean': 'Saved',
  'scope.draftBadge': 'Draft',
  'scope.activeBadge': 'Active',
  'scope.stoppedBadge': 'Stopped',
  'scope.completedBadge': 'Completed',
  'scope.pausedBadge': 'Paused',
  'scope.stat.targets': 'Targets',
  'scope.stat.cidrs': 'CIDRs',
  'scope.stat.domains': 'Domains',
  'scope.stat.exclusions': 'Exclusions',
  'scope.saveHint': 'Save stores the draft scope only; it never starts the engagement or launches the agent.',
  'scope.startHint': 'Start begins the engagement with this scope and launches the agent once the RoE is accepted.',
  'scope.startNeedsScope': 'Add at least one target, CIDR or domain before starting.',
  'scope.startNoRoe': 'Engagement started. Accept the Rules of Engagement below to launch the agent.',
  'scope.startDone': 'Engagement started; the agent is launching.',
  'scope.startLaunchFailed': 'Engagement started, but the agent could not launch. Use Team → Launch agent.',
  'scope.activeHint': 'The engagement is active — Save updates the authorized scope only. Start is hidden.',
  'scope.stoppedHint': 'The engagement is stopped. Restart from scratch to begin a new run.',
  'scope.completedHint': 'The engagement is completed. Restart from scratch to run it again.',
  'scope.saveRequired': 'Save the scope before starting.',
  'scope.entries': '{n} in-scope entries',
  'scope.roeMissing': 'RoE not accepted',
  'scope.roeReady': 'RoE accepted',
  'start.title': 'Start an engagement',
  'start.hint': 'Define the authorized scope. Save keeps it as a draft; Start begins the engagement and launches the native Red Team agent once the RoE is accepted.',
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
  'common.copied': 'Copied',
  'activity.showAll': 'Show all {n}',
  'activity.latestOnly': 'Latest entry shown — open the group for the rest.',
  'activity.plannedCollapsed': 'Queued work stays collapsed until a run starts.',
  'audit.search': 'Search audit trail',
  'audit.searchPlaceholder': 'actor, type, action, target, detail…',
  'audit.groupBy': 'Group by',
  'audit.groupBy.none': 'No grouping',
  'audit.groupBy.phase': 'Phase',
  'audit.groupBy.type': 'Type',
  'audit.groupBy.actor': 'Actor',
  'audit.group': 'Group',
  'audit.allTypes': 'All types',
  'audit.allPhases': 'All phases',
  'audit.export': 'Export',
  'audit.exportJson': 'JSON',
  'audit.exportCsv': 'CSV',
  'audit.exportHint': 'Downloads every audit entry, not only the rows on screen.',
  'audit.exportEmpty': 'Nothing to export yet.',
  'audit.noMatch': 'No audit entries match these filters.',
  'audit.reset': 'Reset filters',
  'audit.entries': '{n} entries',
  'audit.showing': '{visible} of {total} shown',
  'audit.time': 'Time',
  'audit.actor': 'Actor',
  'audit.type': 'Type',
  'audit.phase': 'Phase',
  'audit.action': 'Action',
  'audit.target': 'Target',
  'audit.detail': 'Detail',
  'audit.evidence': 'Evidence',
  'audit.expand': 'Show detail',
  'audit.collapse': 'Hide detail',
  'audit.emptyHint': 'Mode changes, scope edits, tool runs and approvals are appended here as the engagement runs.',
  'audit.searchHint': 'Search matches actor, type, action, target and detail.',
  'team.summary': 'Board summary',
  'team.summaryTotal': 'Tasks',
  'team.summaryReady': 'Ready',
  'team.summaryRunning': 'Running',
  'team.summaryBlocked': 'Blocked',
  'team.summaryDone': 'Done',
  'team.waves': 'Waves & lanes',
  'team.wave': 'Wave {n}',
  'team.lane': 'Lane {n}',
  'team.laneOwner': 'Owner {name}',
  'team.attention': 'Needs attention',
  'team.readyNow': 'Ready to start',
  'team.blockedTasks': 'Blocked tasks',
  'team.noBlocked': 'Nothing is blocked.',
  'team.noReady': 'No task is ready to start.',
  'team.criticHelp': 'What does Run critic do?',
  'team.criticHelpBody': 'Runs deterministic checks over the board — dependencies, owner, deliverable, intent, evidence, result and scope — and returns a pass / warn / block verdict with one line per check. It reads the plan; it never changes it.',
  'team.criticHelpRun': 'The verdict and checks appear below the button.',
  'team.depBlocked': 'Blocked by {id} — {title}',
  'team.depFirst': 'complete it first',
  'team.depDone': 'already done',
  'team.depMissing': 'missing from the board',
  'team.depStatus': 'status: {status}',
  'team.dependencies': 'Dependencies',
  'team.errorFull': 'Full error',
  'team.status.cancelled': 'Cancelled',
  'team.column.planned': 'Planned',
  'team.column.in_progress': 'In progress',
  'team.column.review': 'Review',
  'team.column.blocked': 'Blocked',
  'team.column.done': 'Done',
  'team.column.cancelled': 'Cancelled',
  'team.board': 'Kanban board',
  'team.filters': 'Filters',
  'team.search': 'Search tasks',
  'team.searchPlaceholder': 'Search id, title, owner, role, lane or phase',
  'team.filterRole': 'Role',
  'team.filterOwner': 'Owner',
  'team.filterPhase': 'Phase',
  'team.filterLane': 'Lane',
  'team.filterStatus': 'Status',
  'team.groupBy': 'Group by',
  'team.resetFilters': 'Reset filters',
  'team.noMatches': 'No task matches the current filters.',
  'team.noMatchesHint': 'Reset the filters or clear the search.',
  'team.group.status': 'Status',
  'team.group.role': 'Role',
  'team.group.owner': 'Owner',
  'team.group.phase': 'Phase',
  'team.group.lane': 'Lane',
  'team.noTasksInColumn': 'No tasks',
  'team.wip': 'WIP',
  'team.oldestInProgress': 'Oldest in progress',
  'team.oldestNone': 'None in progress',
  'team.stuck': 'Stuck',
  'team.stuckHint': 'Blocked, waiting on a dependency, or running past the threshold.',
  'team.stuckBadge': 'Stuck',
  'team.runningFor': 'Running for {duration}',
  'team.longBadge': 'Long-running',
  'team.longRunningThreshold': 'Long-running after {minutes} min in progress',
  'team.reviewCount': 'In review',
  'team.owners': 'Responsibility',
  'team.activeTasks': '{n} active task(s)',
  'team.taskId': 'Task id',
  'team.laneLabel': 'Lane',
  'team.waveLabel': 'Wave',
  'team.evidence': 'Evidence',
  'team.evidenceCount': '{n} evidence item(s)',
  'team.evidenceRequired': '{n} evidence requirement(s)',
  'team.lastUpdate': 'Last update',
  'team.duration': 'Duration',
  'team.toolBudget': 'Tool budget',
  'team.responsibleHint': 'The owner is accountable for delivery; focus roles support the task.',
  'team.chart': 'Task bubble chart',
  'team.chartHint': 'X is duration, Y is the status band with priority as the offset, bubble size is tool budget (or evidence count) and colour is status.',
  'team.chartAria': 'Bubble chart of {n} tasks: horizontal axis duration, vertical axis status and priority.',
  'team.chartX': 'Duration / elapsed',
  'team.chartY': 'Status / priority',
  'team.chartSize': 'Bubble size: tool budget or evidence',
  'team.chartLegend': 'Legend',
  'team.chartStuckMark': '! stuck / blocked dependency',
  'team.chartLongMark': '~ long-running',
  'team.chartEmpty': 'No tasks to plot.',
  'team.chartSizeValue': '{value} tools',
  'team.chartEvidenceSize': '{value} evidence',
  'team.chartPoint': '{title} · {status} · {priority} · {duration} · {evidence} evidence · {tools} tool budget',
  'team.chartBlockedRing': 'Dashed ring: blocked dependency',
  'report.actions': 'Report actions',
  'report.dashboard': 'Report dashboard',
  'report.snapshot': 'Engagement snapshot',
  'report.engagementId': 'Engagement',
  'report.client': 'Client',
  'report.mode': 'Security mode',
  'report.status': 'Status',
  'report.scope': 'Scope',
  'report.scopeSummary': '{targets} targets · {domains} domains · {cidrs} CIDRs',
  'report.exclusions': '{n} exclusions',
  'report.build': 'Build',
  'report.reportDate': 'Report date',
  'report.noBuild': 'not reported',
  'report.findingsTotal': '{n} findings',
  'report.severity': 'Severity distribution',
  'report.statusDims': 'Finding status',
  'report.unverified': 'unverified',
  'report.verified': 'verified',
  'report.exploited': 'exploited',
  'report.reported': 'reported',
  'report.evidenceCount': 'Evidence',
  'report.evidenceSize': 'Evidence size',
  'report.coverage': 'Coverage assessment',
  'report.coverageScore': 'Assessment score',
  'report.testedWstg': 'WSTG tests',
  'report.assets': 'Assets',
  'report.webAssets': 'Web targets',
  'report.apiEndpoints': 'API endpoints',
  'report.topology': 'Topology',
  'report.topologyEmpty': 'No topology yet — add scope targets or run recon.',
  'report.topologyNodes': '{n} nodes',
  'report.topologyEdges': '{n} edges',
  'report.downloadSvg': 'Download SVG',
  'report.formatsTitle': 'Report formats',
  'report.formatReady': 'ready',
  'report.formatPending': 'not generated',
  'report.formatSize': 'Size',
  'report.formatLocked': 'locked',
  'report.generatedFiles': 'Generated reports',
  'report.readiness': 'Sign-off & readiness',
  'report.checkPhases': 'Every phase closed',
  'report.checkFindings': 'Findings verified',
  'report.checkEvidence': 'Evidence captured',
  'report.checkReport': 'Final report set generated',
  'report.checkSignoff': 'Engagement completed',
  'report.checkOk': 'ready',
  'report.checkPending': 'pending',
  'report.ready': 'Ready to finalize',
  'report.notReady': 'Not ready yet',
  'report.readinessHint': 'Close every phase, verify findings and generate the report set before sign-off.',
  'report.signedOff': 'Signed off',
  'report.signedOffHint': 'The engagement is finalized; report generation and exports are locked.',
  'report.sarif': 'Export SARIF',
  'report.sarifHint': 'Machine-readable findings for CI and triage tools.',
  'report.evidenceExport': 'Evidence ZIP',
  'report.evidenceHint': 'Download the evidence vault as one archive.',
  'report.sarifDone': 'SARIF written',
  'report.evidenceReady': 'Evidence package ready',
  'report.bundleReady': 'Bundle written',
  'report.exportFailed': 'Export failed',
  'report.lockedHint': 'Finalized engagements keep their report set; exports and downloads stay available.',
  'report.needEngagement': 'Start an engagement to generate a report.',
  'report.generateBlocked': 'Generation is unavailable: {reason}',
  'report.generatingHint': 'Generating {format} report — this can take a few seconds.',
  'assets.openDetail': 'Open asset details',
  'assets.detailTitle': 'Asset details',
  'assets.copyValue': 'Copy value',
  'assets.meta': 'Metadata',
  'assets.linked': 'Linked records',
  'assets.linkedFacts': 'Facts',
  'assets.linkedFindings': 'Findings',
  'assets.linkedEvidence': 'Evidence',
  'assets.noLinks': 'No linked facts, findings or evidence recorded.',
  'assets.nodeId': 'Node id',
  'assets.target': 'Target',
  'assets.rawMeta': 'Raw metadata',
}

Object.assign(RT.dicts.en, {
  'osint.dashboard': 'OSINT dashboard',
  'osint.metricTargets': 'Targets',
  'osint.metricFacts': 'Fact records',
  'osint.metricSources': 'Sources',
  'osint.metricRelations': 'Relations',
  'osint.metricNew': 'New assets',
  'osint.metricCountries': 'Countries',
  'osint.byKind': 'Results by type',
  'osint.topCountries': 'Top countries',
  'osint.topAsns': 'Top ASNs',
  'osint.newDiscoveries': 'Newest discoveries',
  'osint.activity': 'Updates over time',
  'osint.newBadge': 'NEW',
  'osint.newOnly': 'NEW only',
  'osint.allSources': 'All sources',
  'osint.sourceFilter': 'Filter by source',
  'osint.sortBy': 'Sort by',
  'osint.sort.updated': 'Updated',
  'osint.sort.target': 'Target',
  'osint.sort.kind': 'Type',
  'osint.sort.country': 'Country',
  'osint.sort.asn': 'ASN',
  'osint.sort.sources': 'Sources',
  'osint.sort.relations': 'Relations',
  'osint.allTargets': 'All targets',
  'osint.showing': 'Showing',
  'osint.targetTable': 'OSINT targets with ASN, country, ISP, sources and last update.',
  'osint.sourceTable': 'Sources',
  'osint.sourceTableCaption': 'Recorded sources with status, target count and last observation time.',
  'osint.source': 'Source',
  'osint.targetsSeen': 'Targets',
  'osint.lastSeen': 'Last seen',
  'osint.relationshipTable': 'Relationships',
  'osint.relationshipTableCaption': 'Graph relationships between OSINT targets and engagement nodes.',
  'osint.from': 'From',
  'osint.to': 'To',
  'osint.relation': 'Relation',
  'osint.relations': 'Relations',
  'osint.type': 'Type',
  'osint.target': 'Target',
  'osint.ispShort': 'ISP',
  'osint.evidenceOne': '{n} evidence item',
  'osint.evidenceCount': '{n} evidence items',
  'osint.evidenceLinks': 'Evidence',
  'osint.noEvidence': 'No evidence linked to this target.',
  'osint.factLinks': 'Linked facts',
  'osint.noFactLinks': 'No linked fact node recorded.',
  'osint.provenance': 'Field provenance',
  'osint.origin': 'Origin',
  'osint.firstSeen': 'First seen',
  'osint.ports': 'Ports',
  'osint.detailTitle': 'Open target details',
  'osint.ok': 'ok',
  'osint.partial': 'partial',
  'osint.failed': 'failed',
  'osint.idle': 'idle',
  'osint.lookupsShort': 'Lookups'
})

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
  'phase.group.active': 'В работе',
  'phase.group.blocked': 'Заблокированы',
  'phase.group.pending': 'В очереди',
  'phase.group.completed': 'Завершены',
  'phase.progress': '{done}/{total} закрыто',
  'phase.progressLabel': 'Прогресс фаз',
  'phase.skippedCount': '{n} пропущено',
  'phase.completedSummary': '{done} завершено · {skipped} пропущено',
  'phase.toolsShort': '{n} инстр.',
  'phase.findingsShort': '{n} находок',
  'phase.coverage': 'Покрытие',
  'phase.coverageShort': 'покр. {n}%',
  'phase.startedAt': 'Начало',
  'phase.duration': 'Длительность',
  'phase.empty': 'Фазы ещё не загружены.',
  'phase.nextAction': 'Следующее действие',
  'phase.nextNone': 'Все фазы закрыты',
  'phase.evidenceShort': 'доказательств',
  'phase.assetsShort': 'активов',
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
  'activity.status.pending': 'не начато',
  'activity.status.fail': 'ошибка',
  'activity.status.partial': 'частично',
  'activity.status.success': 'завершено',
  'activity.status.expired': 'истекло',
  'activity.status.skipped': 'пропущено',
  'activity.status.done': 'завершено',
  'activity.groups': 'Состояние запусков',
  'activity.group.planned': 'Запланировано / не начато',
  'activity.group.running': 'Выполняется',
  'activity.group.completed': 'Завершено',
  'activity.group.failed': 'Ошибка / отказ / прервано / частично',
  'activity.groupBy': 'Группировать по',
  'activity.groupBy.none': 'Только состояние',
  'activity.groupBy.phase': 'Фазе',
  'activity.groupBy.target': 'Цели',
  'activity.groupBy.tool': 'Инструменту',
  'activity.groupBy.worker': 'Воркеру',
  'activity.filter.state': 'Состояние',
  'activity.filter.allStates': 'Все состояния',
  'activity.state.planned': 'Запланировано',
  'activity.state.running': 'Выполняется',
  'activity.state.completed': 'Завершено',
  'activity.state.failed': 'С ошибкой',
  'activity.count': '{n} запусков',
  'activity.counts': '{planned} запланировано · {running} выполняется · {completed} завершено · {failed} с ошибкой',
  'activity.planned': 'Запланировано',
  'activity.planStep': 'Шаг плана',
  'activity.teamTask': 'Задача команды',
  'activity.plannedHint': 'Работа поставлена в план или на доску команды; инструмент ещё не запускался.',
  'activity.expandGroup': 'Развернуть группу',
  'activity.collapseGroup': 'Свернуть группу',
  'activity.noItems': 'В этой группе ничего нет.',
  'activity.state.label': 'Состояние',
  'activity.target': 'Цель',
  'activity.source': 'Источник',
  'activity.queued': 'в очереди',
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
  'findings.dimensions': 'Измерения оценки',
  'findings.verification': 'Проверка',
  'findings.exploitability': 'Эксплуатируемость',
  'findings.exploitation': 'Результат эксплуатации',
  'findings.verification.verified': 'подтверждена',
  'findings.verification.unverified': 'не подтверждена',
  'findings.exploitability.exploitable': 'эксплуатируема',
  'findings.exploitability.not-exploitable': 'не эксплуатируема',
  'findings.exploitability.unknown': 'неизвестно',
  'findings.exploitation.exploited': 'эксплуатирована',
  'findings.exploitation.not-exploited': 'не эксплуатирована',
  'findings.exploitation.attempted': 'попытка была',
  'findings.exploitation.not-attempted': 'попыток не было',
  'findings.filter.verification': 'Проверка',
  'findings.filter.exploitability': 'Эксплуатируемость',
  'findings.filter.exploitation': 'Результат эксплуатации',
  'findings.filter.all': 'Все',
  'findings.filter.reset': 'Сбросить фильтры',
  'findings.filter.empty': 'Нет находок по этим фильтрам.',
  'findings.legend': 'Легенда статусов',
  'findings.legendHint': 'Три независимых измерения: проверка, эксплуатируемость и результат эксплуатации.',
  'findings.legend.verification.verified': 'Воспроизведена и подтверждена доказательствами.',
  'findings.legend.verification.unverified': 'Заявлена, но не воспроизведена.',
  'findings.legend.exploitability.exploitable': 'Известен путь эксплуатации.',
  'findings.legend.exploitability.not-exploitable': 'Путь исключён.',
  'findings.legend.exploitability.unknown': 'Эксплуатируемость не оценивалась.',
  'findings.legend.exploitation.exploited': 'Зафиксирована успешная эксплуатация.',
  'findings.legend.exploitation.not-exploited': 'Эксплуатация не удалась.',
  'findings.legend.exploitation.attempted': 'Попытка продолжается или неоднозначна.',
  'findings.legend.exploitation.not-attempted': 'Попыток эксплуатации не было.',
  'findings.vector': 'Вектор CVSS',
  'findings.verify': 'Отметить проверенной',
  'assets.title': 'Активы',
  'assets.empty': 'Активов нет.',
  'assets.emptyHint': 'Начните работы или дайте агенту перечислить скоуп, чтобы заполнить активы.',
  'assets.kind': 'Тип',
  'assets.value': 'Актив',
  'assets.phase': 'Фаза',
  'assets.detail': 'Детали',
  'assets.origin': 'Источник',
  'assets.origin.scope': 'Исходный скоуп',
  'assets.origin.discovered': 'Обнаружено',
  'assets.origin.all': 'Все источники',
  'assets.scopeBadge': 'Скоуп',
  'assets.discoveredBadge': 'Обнаружено',
  'assets.newBadge': 'Новое',
  'assets.newHint': 'Обнаружено недавно',
  'assets.initial': 'Исходный скоуп',
  'assets.counts': '{total} всего · {scope} исходных · {discovered} обнаружено · {new} новых',
  'assets.firstSeen': 'Первое появление',
  'assets.lastSeen': 'Последнее появление',
  'assets.source': 'Источник',
  'assets.fact': 'факт {id}',
  'assets.evidence': 'доказательство {id}',
  'assets.noSource': 'источник не записан',
  'assets.kindAll': 'Все типы',
  'assets.sort': 'Сортировка',
  'assets.sort.newest': 'Сначала новые',
  'assets.sort.oldest': 'Сначала старые',
  'assets.sort.name': 'Название',
  'assets.sort.kind': 'По типу',
  'assets.filterEmpty': 'Нет активов по этим фильтрам.',
  'assets.reset': 'Сбросить фильтры',
  'assets.newCount': '{n} новых',
  'assets.node': 'Узел',
  'assets.kindFilter': 'Фильтр по типу',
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
  'roe.accepted': 'Rules of Engagement приняты.',
  'roe.launchHint': 'Примите Rules of Engagement, чтобы запустить агента для этих работ.',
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
  'scope.actions': 'Действия со скоупом',
  'scope.saving': 'Сохранение…',
  'scope.saved': 'Скоуп сохранён.',
  'scope.savedDraft': 'Сохранено как черновик. Работы не начаты.',
  'scope.savedActive': 'Скоуп обновлён для этого проекта.',
  'scope.notSaved': 'ещё не сохранён',
  'scope.lastSaved': 'Последнее сохранение',
  'scope.version': 'v{n}',
  'scope.unsaved': 'Несохранённые изменения',
  'scope.clean': 'Сохранено',
  'scope.draftBadge': 'Черновик',
  'scope.activeBadge': 'Активен',
  'scope.stoppedBadge': 'Остановлен',
  'scope.completedBadge': 'Завершён',
  'scope.pausedBadge': 'Пауза',
  'scope.stat.targets': 'Цели',
  'scope.stat.cidrs': 'CIDR',
  'scope.stat.domains': 'Домены',
  'scope.stat.exclusions': 'Исключения',
  'scope.saveHint': 'Сохранение сохраняет только черновик скоупа; работы не начинаются и агент не запускается.',
  'scope.startHint': 'Старт начинает работы с этим скоупом и запускает агента после принятия RoE.',
  'scope.startNeedsScope': 'Добавьте хотя бы одну цель, CIDR или домен перед запуском.',
  'scope.startNoRoe': 'Работы начаты. Примите Rules of Engagement ниже, чтобы запустить агента.',
  'scope.startDone': 'Работы начаты; агент запускается.',
  'scope.startLaunchFailed': 'Работы начаты, но агент не запустился. Используйте Team → Запустить агента.',
  'scope.activeHint': 'Проект активен — Сохранить обновляет только авторизованный скоуп. Кнопка старта скрыта.',
  'scope.stoppedHint': 'Проект остановлен. Начните заново, чтобы запустить новый прогон.',
  'scope.completedHint': 'Проект завершён. Начните заново для повторного запуска.',
  'scope.saveRequired': 'Сохраните скоуп перед запуском.',
  'scope.entries': '{n} записей в скоупе',
  'scope.roeMissing': 'RoE не принят',
  'scope.roeReady': 'RoE принят',
  'start.title': 'Начать работы',
  'start.hint': 'Определите авторизованный скоуп. Сохранение оставляет черновик; Старт начинает работы и запускает нативного Red Team агента после принятия RoE.',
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
  'common.copied': 'Скопировано',
  'activity.showAll': 'Показать все ({n})',
  'activity.latestOnly': 'Показана последняя запись — раскройте группу, чтобы увидеть остальные.',
  'activity.plannedCollapsed': 'Запланированная работа свёрнута, пока не началось выполнение.',
  'audit.search': 'Поиск по журналу',
  'audit.searchPlaceholder': 'актор, тип, действие, цель, детали…',
  'audit.groupBy': 'Группировка',
  'audit.groupBy.none': 'Без группировки',
  'audit.groupBy.phase': 'Фаза',
  'audit.groupBy.type': 'Тип',
  'audit.groupBy.actor': 'Актор',
  'audit.group': 'Группа',
  'audit.allTypes': 'Все типы',
  'audit.allPhases': 'Все фазы',
  'audit.export': 'Экспорт',
  'audit.exportJson': 'JSON',
  'audit.exportCsv': 'CSV',
  'audit.exportHint': 'Скачивает все записи журнала, а не только видимые строки.',
  'audit.exportEmpty': 'Пока нечего экспортировать.',
  'audit.noMatch': 'Нет записей под эти фильтры.',
  'audit.reset': 'Сбросить фильтры',
  'audit.entries': 'записей: {n}',
  'audit.showing': 'Показано {visible} из {total}',
  'audit.time': 'Время',
  'audit.actor': 'Актор',
  'audit.type': 'Тип',
  'audit.phase': 'Фаза',
  'audit.action': 'Действие',
  'audit.target': 'Цель',
  'audit.detail': 'Детали',
  'audit.evidence': 'Доказательство',
  'audit.expand': 'Показать детали',
  'audit.collapse': 'Скрыть детали',
  'audit.emptyHint': 'Смена режима, правки скоупа, запуски инструментов и согласования попадают сюда по ходу работ.',
  'audit.searchHint': 'Поиск по актору, типу, действию, цели и деталям.',
  'team.summary': 'Сводка по доске',
  'team.summaryTotal': 'Задачи',
  'team.summaryReady': 'Готовы',
  'team.summaryRunning': 'В работе',
  'team.summaryBlocked': 'Заблокированы',
  'team.summaryDone': 'Готово',
  'team.waves': 'Волны и линии',
  'team.wave': 'Волна {n}',
  'team.lane': 'Линия {n}',
  'team.laneOwner': 'Исполнитель {name}',
  'team.attention': 'Требует внимания',
  'team.readyNow': 'Можно начинать',
  'team.blockedTasks': 'Заблокированные задачи',
  'team.noBlocked': 'Ничего не заблокировано.',
  'team.noReady': 'Нет задач, готовых к запуску.',
  'team.criticHelp': 'Что делает Run critic?',
  'team.criticHelpBody': 'Запускает детерминированные проверки доски — зависимости, исполнитель, результат, intent, доказательства, итог и скоуп — и возвращает вердикт pass / warn / block с построчными деталями. Он только читает план и ничего не меняет.',
  'team.criticHelpRun': 'Вердикт и проверки появляются под кнопкой.',
  'team.depBlocked': 'Блокирует {id} — {title}',
  'team.depFirst': 'сначала завершите её',
  'team.depDone': 'уже выполнена',
  'team.depMissing': 'отсутствует на доске',
  'team.depStatus': 'статус: {status}',
  'team.dependencies': 'Зависимости',
  'team.errorFull': 'Полный текст ошибки',
  'team.status.cancelled': 'Отменена',
  'team.column.planned': 'Запланировано',
  'team.column.in_progress': 'В работе',
  'team.column.review': 'Проверка',
  'team.column.blocked': 'Заблокировано',
  'team.column.done': 'Готово',
  'team.column.cancelled': 'Отменено',
  'team.board': 'Kanban-доска',
  'team.filters': 'Фильтры',
  'team.search': 'Поиск задач',
  'team.searchPlaceholder': 'Поиск по id, названию, владельцу, роли, линии или фазе',
  'team.filterRole': 'Роль',
  'team.filterOwner': 'Владелец',
  'team.filterPhase': 'Фаза',
  'team.filterLane': 'Линия',
  'team.filterStatus': 'Статус',
  'team.groupBy': 'Группировать',
  'team.resetFilters': 'Сбросить фильтры',
  'team.noMatches': 'Ни одна задача не подходит под фильтры.',
  'team.noMatchesHint': 'Сбросьте фильтры или очистите поиск.',
  'team.group.status': 'Статус',
  'team.group.role': 'Роль',
  'team.group.owner': 'Владелец',
  'team.group.phase': 'Фаза',
  'team.group.lane': 'Линия',
  'team.noTasksInColumn': 'Нет задач',
  'team.wip': 'В работе',
  'team.oldestInProgress': 'Дольше всех в работе',
  'team.oldestNone': 'Нет задач в работе',
  'team.stuck': 'Застряло',
  'team.stuckHint': 'Заблокировано, ждёт зависимость или идёт дольше порога.',
  'team.stuckBadge': 'Застряло',
  'team.runningFor': 'Выполняется {duration}',
  'team.longBadge': 'Долго',
  'team.longRunningThreshold': 'Долго после {minutes} мин в работе',
  'team.reviewCount': 'На проверке',
  'team.owners': 'Ответственность',
  'team.activeTasks': 'Активных задач: {n}',
  'team.taskId': 'Id задачи',
  'team.laneLabel': 'Линия',
  'team.waveLabel': 'Волна',
  'team.evidence': 'Доказательства',
  'team.evidenceCount': 'Доказательств: {n}',
  'team.evidenceRequired': 'Требуется доказательств: {n}',
  'team.lastUpdate': 'Обновлено',
  'team.duration': 'Длительность',
  'team.toolBudget': 'Бюджет инструментов',
  'team.responsibleHint': 'Владелец отвечает за результат; роли фокуса поддерживают задачу.',
  'team.chart': 'Пузырьковая диаграмма задач',
  'team.chartHint': 'X — длительность, Y — полоса статуса со смещением по приоритету, размер — бюджет инструментов (или число доказательств), цвет — статус.',
  'team.chartAria': 'Пузырьковая диаграмма {n} задач: по горизонтали длительность, по вертикали статус и приоритет.',
  'team.chartX': 'Длительность / прошедшее время',
  'team.chartY': 'Статус / приоритет',
  'team.chartSize': 'Размер: бюджет инструментов или доказательства',
  'team.chartLegend': 'Легенда',
  'team.chartStuckMark': '! застряло / блокирующая зависимость',
  'team.chartLongMark': '~ долго выполняется',
  'team.chartEmpty': 'Нет задач для отображения.',
  'team.chartSizeValue': 'Инструментов: {value}',
  'team.chartEvidenceSize': 'Доказательств: {value}',
  'team.chartPoint': '{title} · {status} · {priority} · {duration} · доказательств: {evidence} · бюджет инструментов: {tools}',
  'team.chartBlockedRing': 'Пунктирное кольцо: блокирующая зависимость',
  'report.actions': 'Действия с отчётом',
  'report.dashboard': 'Панель отчёта',
  'report.snapshot': 'Сводка по работе',
  'report.engagementId': 'Работа',
  'report.client': 'Клиент',
  'report.mode': 'Режим',
  'report.status': 'Статус',
  'report.scope': 'Область',
  'report.scopeSummary': '{targets} целей · {domains} доменов · {cidrs} CIDR',
  'report.exclusions': '{n} исключений',
  'report.build': 'Сборка',
  'report.reportDate': 'Дата отчёта',
  'report.noBuild': 'нет данных',
  'report.findingsTotal': '{n} находок',
  'report.severity': 'Распределение по критичности',
  'report.statusDims': 'Статус находок',
  'report.unverified': 'непроверенные',
  'report.verified': 'подтверждённые',
  'report.exploited': 'эксплуатированные',
  'report.reported': 'в отчёте',
  'report.evidenceCount': 'Доказательства',
  'report.evidenceSize': 'Объём доказательств',
  'report.coverage': 'Оценка покрытия',
  'report.coverageScore': 'Оценка',
  'report.testedWstg': 'Тесты WSTG',
  'report.assets': 'Активы',
  'report.webAssets': 'Веб-цели',
  'report.apiEndpoints': 'API-эндпоинты',
  'report.topology': 'Топология',
  'report.topologyEmpty': 'Топологии пока нет — добавьте цели или запустите разведку.',
  'report.topologyNodes': '{n} узлов',
  'report.topologyEdges': '{n} связей',
  'report.downloadSvg': 'Скачать SVG',
  'report.formatsTitle': 'Форматы отчёта',
  'report.formatReady': 'готов',
  'report.formatPending': 'не сформирован',
  'report.formatSize': 'Размер',
  'report.formatLocked': 'заблокировано',
  'report.generatedFiles': 'Сформированные отчёты',
  'report.readiness': 'Подпись и готовность',
  'report.checkPhases': 'Все фазы закрыты',
  'report.checkFindings': 'Находки подтверждены',
  'report.checkEvidence': 'Доказательства собраны',
  'report.checkReport': 'Итоговый комплект сформирован',
  'report.checkSignoff': 'Работа завершена',
  'report.checkOk': 'готово',
  'report.checkPending': 'ожидает',
  'report.ready': 'Готово к завершению',
  'report.notReady': 'Ещё не готово',
  'report.readinessHint': 'Закройте все фазы, подтвердите находки и сформируйте комплект отчётов.',
  'report.signedOff': 'Подписано',
  'report.signedOffHint': 'Работа завершена; генерация отчётов и экспорт заблокированы.',
  'report.sarif': 'Экспорт SARIF',
  'report.sarifHint': 'Машиночитаемые находки для CI и триажа.',
  'report.evidenceExport': 'Архив доказательств',
  'report.evidenceHint': 'Скачать хранилище доказательств одним архивом.',
  'report.sarifDone': 'SARIF записан',
  'report.evidenceReady': 'Архив доказательств готов',
  'report.bundleReady': 'Архив записан',
  'report.exportFailed': 'Ошибка экспорта',
  'report.lockedHint': 'У завершённой работы комплект отчётов фиксирован; экспорт и скачивание доступны.',
  'report.needEngagement': 'Начните работы, чтобы сформировать отчёт.',
  'report.generateBlocked': 'Формирование недоступно: {reason}',
  'report.generatingHint': 'Формируется отчёт {format} — это может занять несколько секунд.',
  'assets.openDetail': 'Открыть карточку актива',
  'assets.detailTitle': 'Карточка актива',
  'assets.copyValue': 'Скопировать значение',
  'assets.meta': 'Метаданные',
  'assets.linked': 'Связанные записи',
  'assets.linkedFacts': 'Факты',
  'assets.linkedFindings': 'Находки',
  'assets.linkedEvidence': 'Доказательства',
  'assets.noLinks': 'Связанных фактов, находок или доказательств нет.',
  'assets.nodeId': 'Идентификатор узла',
  'assets.target': 'Цель',
  'assets.rawMeta': 'Сырые метаданные',
}

/* Workflow-quality additions (Activity/Audit/Team/Report/Assets). Kept as a
   separate assign so the main dictionaries stay browsable. */
/* OSINT dashboard labels. Kept in a separate assign so both dictionaries stay
   browsable; osintT() still falls back to the English literal for any miss. */
Object.assign(RT.dicts.ru, {
  'osint.dashboard': 'Панель OSINT',
  'osint.metricTargets': 'Цели',
  'osint.metricFacts': 'Записей фактов',
  'osint.metricSources': 'Источники',
  'osint.metricRelations': 'Связи',
  'osint.metricNew': 'Новые активы',
  'osint.metricCountries': 'Страны',
  'osint.byKind': 'Результаты по типу',
  'osint.topCountries': 'Топ стран',
  'osint.topAsns': 'Топ ASN',
  'osint.newDiscoveries': 'Новые находки',
  'osint.activity': 'Обновления во времени',
  'osint.newBadge': 'НОВОЕ',
  'osint.newOnly': 'Только новые',
  'osint.allSources': 'Все источники',
  'osint.sourceFilter': 'Фильтр по источнику',
  'osint.sortBy': 'Сортировка',
  'osint.sort.updated': 'Обновление',
  'osint.sort.target': 'Цель',
  'osint.sort.kind': 'Тип',
  'osint.sort.country': 'Страна',
  'osint.sort.asn': 'ASN',
  'osint.sort.sources': 'Источники',
  'osint.sort.relations': 'Связи',
  'osint.allTargets': 'Все цели',
  'osint.showing': 'Показано',
  'osint.targetTable': 'Цели OSINT с ASN, страной, ISP, источниками и временем обновления.',
  'osint.sourceTable': 'Источники',
  'osint.sourceTableCaption': 'Записанные источники со статусом, числом целей и временем последнего наблюдения.',
  'osint.source': 'Источник',
  'osint.targetsSeen': 'Цели',
  'osint.lastSeen': 'Последнее наблюдение',
  'osint.relationshipTable': 'Связи',
  'osint.relationshipTableCaption': 'Связи графа между целями OSINT и узлами работ.',
  'osint.from': 'От',
  'osint.to': 'К',
  'osint.relation': 'Связь',
  'osint.relations': 'Связи',
  'osint.type': 'Тип',
  'osint.target': 'Цель',
  'osint.ispShort': 'ISP',
  'osint.evidenceOne': '{n} доказательство',
  'osint.evidenceCount': '{n} доказательств',
  'osint.evidenceLinks': 'Доказательства',
  'osint.noEvidence': 'Доказательства для этой цели не связаны.',
  'osint.factLinks': 'Связанные факты',
  'osint.noFactLinks': 'Связанный узел факта не записан.',
  'osint.provenance': 'Происхождение полей',
  'osint.origin': 'Происхождение',
  'osint.firstSeen': 'Первое наблюдение',
  'osint.ports': 'Порты',
  'osint.detailTitle': 'Открыть карточку цели',
  'osint.ok': 'ок',
  'osint.partial': 'частично',
  'osint.failed': 'ошибка',
  'osint.idle': 'нет данных',
  'osint.lookupsShort': 'Запросы'
})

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
  '.rt-phase-name{display:block;min-width:0;font-size:12px;line-height:1.3;overflow:hidden;text-overflow:ellipsis;}',
  '.rt-phase-meta{display:block;max-width:100%;font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
  '.rt-phasebar-title{font-size:11.5px;}',
  '.rt-phasebar-count{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;padding:0 5px;border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:999px;background:var(--dsw-alias-bg-layer-1,#1d2026);}',
  '.rt-phase-progress{padding:0 10px 7px;display:flex;flex-direction:column;gap:4px;flex:none;}',
  '.rt-phase-progress-text{display:flex;align-items:center;justify-content:space-between;gap:6px;font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);min-width:0;}',
  '.rt-phase-progress-skip{color:var(--rt-warn-text);white-space:nowrap;}',
  '.rt-phases{display:flex;flex-direction:column;gap:1px;overflow:auto;min-height:0;flex:1 1 auto;padding:0 6px 6px;}',
  '.rt-phase-group{display:flex;flex-direction:column;gap:1px;min-width:0;}',
  '.rt-phase-group-head{display:flex;align-items:center;gap:5px;width:100%;padding:5px 5px 3px;border:0;background:transparent;color:var(--dsw-alias-label-secondary,#9aa0aa);font-size:11.5px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;cursor:pointer;border-radius:6px;min-width:0;}',
  '.rt-phase-group-head:hover{color:var(--dsw-alias-label-primary,#e6e6e6);background:var(--dsw-alias-bg-layer-1,#1d2026);}',
  '.rt-phase-group-head:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#7aa2ff);outline-offset:-2px;}',
  '.rt-phase-group-label{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
  '.rt-phase-group-count{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;padding:0 4px;border-radius:999px;background:var(--dsw-alias-bg-layer-2,#252932);}',
  '.rt-phase-group-icon{display:inline-flex;width:12px;height:12px;flex:none;align-items:center;justify-content:center;}',
  '.rt-phase-group-icon[data-status="active"]{color:var(--dsw-alias-brand-primary,#4f8cff);}',
  '.rt-phase-group-icon[data-status="blocked"]{color:var(--dsw-alias-state-error-primary,#e5484d);}',
  '.rt-phase-group-icon[data-status="completed"]{color:var(--dsw-alias-state-success-primary,#2f9e6b);}',
  '.rt-phase-caret{display:inline-flex;margin-left:auto;transition:transform 120ms ease;}',
  '.rt-phase-group-head[data-open="true"] .rt-phase-caret{transform:rotate(90deg);}',
  '.rt-phase-entry{min-width:0;}',
  '.rt-phase[data-current="true"]{border-color:color-mix(in srgb,var(--dsw-alias-brand-primary,#4f8cff) 48%,transparent);background:color-mix(in srgb,var(--dsw-alias-brand-primary,#4f8cff) 12%,transparent);}',
  '.rt-phase-line{display:flex;align-items:center;gap:5px;min-width:0;width:100%;}',
  '.rt-phase-icon{display:inline-flex;width:13px;height:13px;flex:none;align-items:center;justify-content:center;color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '.rt-phase-icon[data-status="running"]{color:var(--dsw-alias-brand-primary,#4f8cff);}',
  '.rt-phase-icon[data-status="done"]{color:var(--dsw-alias-state-success-primary,#2f9e6b);}',
  '.rt-phase-icon[data-status="blocked"]{color:var(--dsw-alias-state-error-primary,#e5484d);}',
  '.rt-phase-icon[data-status="skipped"]{color:var(--dsw-alias-state-warn-primary,#e0a030);}',
  '.rt-phase-count{margin-left:auto;font-size:11.5px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;padding:0 4px;border-radius:999px;background:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 18%,transparent);color:var(--rt-err-text);}',
  '.rt-phase-summary{padding:2px 6px 4px 23px;font-size:11.5px;line-height:1.3;color:var(--dsw-alias-label-secondary,#9aa0aa);white-space:normal;overflow-wrap:anywhere;}',
  '.rt-phase-reason{display:flex;align-items:flex-start;gap:4px;padding:0 6px 5px 23px;font-size:11.5px;line-height:1.35;color:var(--rt-warn-text);min-width:0;}',
  '.rt-phase-reason[data-status="blocked"]{color:var(--rt-err-text);}',
  '.rt-phase-reason span{overflow:hidden;text-overflow:ellipsis;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;}',
  '.rt-phase-detail{display:flex;flex-direction:column;gap:4px;padding:5px 6px 6px 8px;border-top:1px dashed var(--dsw-alias-border-l1,#2a2e36);margin:0 0 4px 4px;}',
  '.rt-phase-detail-meta{display:flex;flex-wrap:wrap;gap:2px 8px;font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);min-width:0;}',
  '.rt-phase-chips{display:flex;flex-wrap:wrap;gap:3px;}',
  '.rt-chip.sm{font-size:11.5px;padding:1px 5px;gap:3px;}',
  '.rt-phase-actions{display:flex;gap:2px;flex-wrap:wrap;}',
  '.rt-phase-next{flex:none;border-top:1px solid var(--dsw-alias-border-l2,#30343b);padding:6px 10px 8px;display:flex;flex-direction:column;gap:2px;min-width:0;background:var(--dsw-alias-bg-layer-1,#1d2026);}',
  '.rt-phase-next-label{font-size:11.5px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '.rt-phase-next-name{font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}',
  '.rt-phase-next-reason{font-size:11.5px;line-height:1.35;color:var(--dsw-alias-label-secondary,#9aa0aa);display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;}',
  '.rt-phase-footer-chips{display:flex;gap:4px;flex-wrap:wrap;margin-top:3px;overflow:hidden;}',
  '.rt-phase-empty{padding:8px 6px;font-size:11px;color:var(--dsw-alias-label-secondary,#9aa0aa);}',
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
  '.rt-root [style*="font-size:11px"],.rt-root [style*="font-size: 10.5px"],.rt-root [style*="font-size:11px"],.rt-root [style*="font-size: 10px"],.rt-root [style*="font-size:11px"],.rt-root [style*="font-size: 11px"]{font-size:11.5px!important;}',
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
  /* OSINT dashboard: metrics, bar panels, tables and the detail modal. */
  '.rt-sr-only{position:absolute!important;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}',
  '.rt-osint-scroll{display:flex;flex-direction:column;gap:10px;flex:1 1 auto;min-height:0;min-width:0;overflow:auto;padding:10px}',
  '.rt-osint-scroll>*{flex:0 0 auto}',
  '.rt-osint-count{font-size:11px;font-weight:400;color:var(--dsw-alias-label-secondary,currentColor)}',
  '.rt-osint-metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(94px,1fr));gap:6px;min-width:0}',
  '.rt-osint-metric{display:flex;flex-direction:column;gap:1px;min-width:0;padding:7px 9px;border:1px solid var(--dsw-alias-border-l2,rgba(127,127,127,.3));border-radius:9px;background:var(--dsw-alias-card-fill,var(--dsw-alias-bg-layer-1,rgba(127,127,127,.08)))}',
  '.rt-osint-metric-value{font-size:18px;font-weight:700;line-height:1.1;font-variant-numeric:tabular-nums}',
  '.rt-osint-metric-label{font-size:11.5px;line-height:1.3;letter-spacing:.04em;text-transform:uppercase;color:var(--dsw-alias-label-secondary,currentColor);overflow-wrap:anywhere}',
  '.rt-osint-activity{display:flex;align-items:center;gap:8px;min-width:0;padding:0 1px}',
  '.rt-osint-activity-label{flex:none;font-size:11.5px;letter-spacing:.04em;text-transform:uppercase;color:var(--dsw-alias-label-tertiary,currentColor)}',
  '.rt-osint-spark{display:flex;align-items:flex-end;gap:2px;height:26px;flex:1 1 auto;min-width:0}',
  '.rt-osint-spark-bar{flex:1 1 0;min-width:3px;border-radius:2px 2px 0 0;background:color-mix(in srgb,var(--rt-accent) 62%,transparent)}',
  '.rt-osint-panels{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px;min-width:0}',
  '.rt-osint-panel{display:flex;flex-direction:column;gap:6px;min-width:0;padding:8px 9px;border:1px solid var(--dsw-alias-border-l2,rgba(127,127,127,.3));border-radius:10px;background:var(--dsw-alias-card-fill,var(--dsw-alias-bg-layer-1,rgba(127,127,127,.08)))}',
  '.rt-osint-panel-title{font-size:11.5px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--dsw-alias-label-secondary,currentColor)}',
  '.rt-osint-bars{display:flex;flex-direction:column;gap:3px;min-width:0}',
  '.rt-osint-bar{display:flex;align-items:center;gap:6px;min-width:0;font-size:11px}',
  '.rt-osint-bar-label{flex:0 0 76px;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--dsw-alias-label-secondary,currentColor)}',
  '.rt-osint-bar-track{flex:1 1 auto;height:6px;border-radius:3px;background:var(--dsw-alias-border-l1,rgba(127,127,127,.22));overflow:hidden}',
  '.rt-osint-bar-fill{display:block;height:100%;border-radius:3px}',
  '.rt-osint-bar-count{flex:none;min-width:18px;text-align:right;font-size:11px;font-variant-numeric:tabular-nums}',
  '.rt-osint-news{display:flex;flex-direction:column;gap:3px;min-width:0}',
  '.rt-osint-news-row{display:flex;align-items:center;gap:6px;min-width:0;padding:3px 4px;border:1px solid transparent;border-radius:6px;background:transparent;color:inherit;font:inherit;font-size:11px;text-align:left;cursor:pointer}',
  '.rt-osint-news-row:hover{background:var(--dsw-alias-interactive-bg-hover,rgba(127,127,127,.12));border-color:var(--dsw-alias-border-l1,rgba(127,127,127,.24))}',
  '.rt-osint-news-row:focus-visible{outline:2px solid var(--rt-accent);outline-offset:1px}',
  '.rt-osint-news-target{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}',
  '.rt-osint-news-time{flex:none;font-size:11.5px;color:var(--dsw-alias-label-tertiary,currentColor)}',
  '.rt-osint-block{min-width:0;border:1px solid var(--dsw-alias-border-l2,rgba(127,127,127,.3));border-radius:10px;background:var(--dsw-alias-card-fill,var(--dsw-alias-bg-layer-1,rgba(127,127,127,.08)));overflow:hidden}',
  '.rt-osint-block-head{display:flex;align-items:center;justify-content:space-between;gap:6px;min-width:0;padding:7px 9px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.22))}',
  '.rt-osint-block-title{margin:0;font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--dsw-alias-label-secondary,currentColor);overflow-wrap:anywhere}',
  '.rt-osint-block-note{flex:none;font-size:11.5px;color:var(--dsw-alias-label-tertiary,currentColor);font-variant-numeric:tabular-nums}',
  '.rt-osint-tablewrap{max-width:100%;min-width:0;overflow-x:auto}',
  '.rt-osint-table{width:100%;border-collapse:collapse;font-size:11.5px}',
  '.rt-osint-table th{position:sticky;top:0;z-index:1;padding:4px 7px;border-bottom:1px solid var(--dsw-alias-border-l2,rgba(127,127,127,.3));background:var(--dsw-alias-bg-layer-2,var(--dsw-alias-bg-layer-1,#161921));text-align:left;font-weight:650;color:var(--dsw-alias-label-secondary,currentColor);white-space:nowrap}',
  '.rt-osint-table td{padding:4px 7px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.16));vertical-align:top;overflow-wrap:anywhere}',
  '.rt-osint-table tr:last-child td{border-bottom:0}',
  '.rt-osint-table-row:hover td{background:var(--dsw-alias-interactive-bg-hover,rgba(127,127,127,.08))}',
  '.rt-osint-table-row[data-new="true"] td:first-child{box-shadow:inset 2px 0 0 var(--dsw-alias-state-warn-primary,#d4a017)}',
  '.rt-osint-nowrap{white-space:nowrap}',
  '.rt-osint-sort{display:inline-flex;align-items:center;gap:2px;padding:0;border:0;background:transparent;color:inherit;font:inherit;font-weight:650;cursor:pointer}',
  '.rt-osint-sort:hover{color:var(--dsw-alias-label-primary,currentColor)}',
  '.rt-osint-sort:focus-visible{outline:2px solid var(--rt-accent);outline-offset:2px;border-radius:3px}',
  '.rt-osint-sort-active{color:var(--rt-accent,var(--dsw-alias-brand-primary,#4f8cff))}',
  '.rt-osint-sort-arrow{font-size:11.5px}',
  '.rt-osint-cell-target{display:flex;align-items:center;gap:5px;min-width:0}',
  '.rt-osint-target-btn{min-width:0;padding:0;border:0;background:transparent;color:inherit;font:inherit;text-align:left;cursor:pointer}',
  '.rt-osint-target-btn:hover .rt-osint-mono{text-decoration:underline}',
  '.rt-osint-target-btn:focus-visible{outline:2px solid var(--rt-accent);outline-offset:1px;border-radius:3px}',
  '.rt-osint-mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-weight:600;overflow-wrap:anywhere;word-break:break-word}',
  '.rt-osint-kind-chip{display:inline-flex;align-items:center;padding:1px 6px;border:1px solid var(--rt-osint-kind,var(--rt-accent));border-radius:999px;font-size:11.5px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;white-space:nowrap}',
  '.rt-osint-status{font-size:11.5px;font-weight:700;letter-spacing:.04em;text-transform:uppercase}',
  '.rt-osint-status[data-status="ok"]{color:var(--dsw-alias-state-success-primary,#2f9e6b)}',
  '.rt-osint-status[data-status="partial"]{color:var(--dsw-alias-state-warn-primary,#d4a017)}',
  '.rt-osint-status[data-status="error"]{color:var(--dsw-alias-state-error-primary,#e5484d)}',
  '.rt-osint-status[data-status="idle"]{color:var(--dsw-alias-label-tertiary,currentColor)}',
  '.rt-osint-link{padding:0;border:0;background:transparent;color:var(--dsw-alias-link,var(--rt-accent));font:inherit;text-align:left;cursor:pointer;overflow-wrap:anywhere}',
  '.rt-osint-link:hover{text-decoration:underline}',
  '.rt-osint-link:focus-visible{outline:2px solid var(--rt-accent);outline-offset:1px;border-radius:3px}',
  '.rt-osint-select-wrap{display:inline-flex;min-width:0}',
  '.rt-osint-select{flex:0 1 132px;min-width:104px;height:24px;padding:0 4px;font-size:11px}',
  '.rt-osint-newonly[aria-pressed="true"]{border-color:var(--dsw-alias-state-warn-primary,#d4a017);color:var(--dsw-alias-state-warn-primary,#d4a017);font-weight:700}',
  '.rt-osint-chip-strong{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px}',
  '.rt-osint-modal{position:absolute;inset:0;z-index:30;display:flex;align-items:stretch;justify-content:flex-end;min-width:0;background:rgba(0,0,0,.42)}',
  '.rt-osint-modal-card{display:flex;flex-direction:column;width:min(560px,100%);max-width:100%;height:100%;min-width:0;background:var(--dsw-alias-bg-layer-1,var(--dsw-alias-bg-base,#16181d));border-left:1px solid var(--dsw-alias-border-l2,rgba(127,127,127,.3));box-shadow:-14px 0 32px rgba(0,0,0,.28);color:var(--dsw-alias-label-primary,currentColor);font:inherit;font-size:12px;overflow:hidden}',
  '.rt-osint-modal-card .rt-osint-detail-head{display:flex;align-items:center;gap:7px;min-width:0;padding:9px 8px 9px 11px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(127,127,127,.22));flex:none}',
  '.rt-osint-modal-card .rt-osint-detail-close{margin-left:auto;width:28px;height:28px;border-radius:7px;border:1px solid transparent;background:transparent;color:inherit;font:inherit;font-size:16px;line-height:1;display:inline-flex;align-items:center;justify-content:center;cursor:pointer;flex:none}',
  '.rt-osint-modal-card .rt-osint-detail-close:hover{background:var(--dsw-alias-interactive-bg-hover,rgba(127,127,127,.16))}',
  '.rt-osint-modal-card .rt-osint-detail-close:focus-visible{outline:2px solid var(--rt-accent);outline-offset:1px}',
  '.rt-osint-modal-card .rt-osint-detail-body{flex:1 1 auto;min-height:0;overflow:auto;display:flex;flex-direction:column;gap:9px;padding:10px 11px 20px}',
  '.rt-osint-modal-card .rt-osint-detail-target{margin:0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;font-weight:650;line-height:1.35;overflow-wrap:anywhere;word-break:break-word}',
  '.rt-osint-modal-card .rt-osint-detail-meta{display:flex;align-items:center;gap:7px;flex-wrap:wrap;min-width:0;font-size:11.5px;color:var(--dsw-alias-label-secondary,currentColor)}',
  '@container rt-root (max-width: 820px){.rt-osint-col-lg{display:none}.rt-osint-panels{grid-template-columns:repeat(2,minmax(0,1fr))}}',
  '@container rt-root (max-width: 620px){.rt-osint-panels{grid-template-columns:1fr}.rt-osint-col-md{display:none}.rt-osint-modal-card{width:100%}.rt-osint-block-note{display:none}}',
  '@container rt-root (max-width: 420px){.rt-osint-scroll{padding:8px;gap:8px}.rt-osint-col-sm{display:none}.rt-osint-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.rt-osint-bar-label{flex-basis:62px}.rt-osint-toolbar{gap:5px}.rt-osint-select,.rt-osint-search{flex:1 1 100%;max-width:none}.rt-osint-head-actions{width:100%}.rt-osint-modal-card .rt-osint-row{grid-template-columns:minmax(92px,104px) minmax(0,1fr)}.rt-osint-modal-card .rt-osint-row-label{font-size:11.5px}}',
  '@media (prefers-reduced-motion:reduce){.rt-osint *{transition:none!important;animation:none!important}}',
  /* ------------------------- workflow drawers ------------------------- */
  '.rt-banner.ok{color:var(--dsw-alias-label-primary,#e6e6e6);background:color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 12%,var(--dsw-alias-bg-layer-1,#1d2026));border-color:color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 38%,transparent);}',
  '.rt-scope-status{display:flex;flex-direction:column;gap:7px;padding:8px 9px;border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:9px;background:color-mix(in srgb,var(--rt-accent) 4%,var(--dsw-alias-bg-layer-1,#1d2026));min-width:0;}',
  '.rt-scope-status[data-state="draft"]{border-style:dashed;}',
  '.rt-scope-status[data-state="stopped"]{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 35%,transparent);}',
  '.rt-scope-status-head{display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0;}',
  '.rt-scope-status-head strong{overflow-wrap:anywhere;}',
  '.rt-scope-status-meta{display:flex;align-items:center;gap:5px;flex-wrap:wrap;font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);min-width:0;}',
  '.rt-scope-counts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:5px;min-width:0;}',
  '.rt-scope-count{border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:7px;padding:4px 6px;background:var(--dsw-alias-bg-layer-1,#1d2026);display:flex;flex-direction:column;gap:1px;min-width:0;}',
  '.rt-scope-count b{font-size:13px;font-variant-numeric:tabular-nums;line-height:1.2;}',
  '.rt-scope-count span{font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
  '.rt-scope-dirty{color:var(--rt-warn-text);font-size:11.5px;font-weight:600;}',
  '.rt-scope-actions{display:flex;align-items:center;gap:7px;flex-wrap:wrap;min-width:0;}',
  '.rt-scope-actions .rt-btn{min-height:30px;}',
  '.rt-scope-note{font-size:11.5px;line-height:1.45;color:var(--dsw-alias-label-secondary,#9aa0aa);overflow-wrap:anywhere;}',
  '.rt-origin-badge{display:inline-flex;align-items:center;gap:4px;padding:0 6px;border-radius:999px;border:1px solid var(--dsw-alias-border-l2,#30343b);font-size:11px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;white-space:nowrap;background:var(--dsw-alias-bg-layer-2,#252932);}',
  '.rt-origin-badge[data-origin="scope"]{color:var(--rt-warn-text);border-color:color-mix(in srgb,var(--rt-asset) 55%,transparent);background:color-mix(in srgb,var(--rt-asset) 14%,var(--dsw-alias-bg-layer-1,#1d2026));}',
  '.rt-origin-badge[data-origin="discovered"]{color:var(--dsw-alias-label-primary,#e6e6e6);border-color:color-mix(in srgb,var(--rt-accent) 55%,transparent);background:color-mix(in srgb,var(--rt-accent) 14%,var(--dsw-alias-bg-layer-1,#1d2026));}',
  '.rt-new-badge{display:inline-flex;align-items:center;padding:0 6px;border-radius:999px;border:1px solid var(--rt-accent);color:var(--dsw-alias-label-primary,#e6e6e6);background:color-mix(in srgb,var(--rt-accent) 20%,var(--dsw-alias-bg-layer-1,#1d2026));font-size:11.5px;font-weight:800;letter-spacing:.06em;text-transform:uppercase;white-space:nowrap;}',
  '.rt-asset-card{border-left:3px solid var(--dsw-alias-border-l2,#30343b);}',
  '.rt-asset-card[data-origin="scope"]{border-left-color:var(--rt-asset);}',
  '.rt-asset-card[data-origin="discovered"]{border-left-color:var(--rt-accent);}',
  '.rt-asset-card[data-new="true"]{border-color:var(--rt-accent);box-shadow:inset 0 0 0 1px color-mix(in srgb,var(--rt-accent) 45%,transparent);}',
  '.rt-asset-head{position:sticky;top:0;z-index:9;background:var(--dsw-specific-sidebar-fill,var(--dsw-alias-bg-base,#16181d));border-bottom:1px solid var(--dsw-alias-border-l2,#30343b);}',
  '.rt-asset-filters{display:flex;align-items:center;gap:4px;flex-wrap:wrap;min-width:0;}',
  '.rt-kind-filter{appearance:none;border:1px solid transparent;background:transparent;color:var(--dsw-alias-label-secondary,#9aa0aa);border-radius:999px;padding:2px 8px;font:inherit;font-size:11.5px;line-height:1.5;cursor:pointer;white-space:nowrap;}',
  '.rt-kind-filter:hover{background:var(--dsw-alias-interactive-bg-hover,rgba(127,127,127,.12));color:var(--dsw-alias-label-primary,#e6e6e6);}',
  '.rt-kind-filter[aria-pressed="true"]{border-color:var(--dsw-alias-border-l2,#464b55);background:var(--dsw-alias-bg-layer-2,#252932);color:var(--dsw-alias-label-primary,#e6e6e6);font-weight:650;}',
  '.rt-kind-filter:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#7aa2ff);outline-offset:1px;}',
  '.rt-asset-meta{display:flex;align-items:center;gap:4px;flex-wrap:wrap;font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);min-width:0;}',
  '.rt-asset-meta span{overflow-wrap:anywhere;}',
  '.rt-asset-source{display:inline-flex;align-items:center;gap:4px;max-width:100%;padding:0 6px;border-radius:6px;border:1px solid var(--dsw-alias-border-l2,#30343b);font-size:11px;overflow-wrap:anywhere;}',
  '.rt-activity-toolbar{display:flex;align-items:center;gap:6px;flex-wrap:wrap;padding:8px 10px;border-bottom:1px solid var(--dsw-alias-border-l2,#30343b);min-width:0;}',
  '.rt-activity-toolbar .rt-select{width:auto;font-size:11.5px;max-width:100%;}',
  '.rt-activity-groups{display:flex;flex-direction:column;gap:7px;padding:8px 10px 14px;min-width:0;}',
  '.rt-activity-group{border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:9px;overflow:hidden;background:var(--dsw-alias-bg-layer-1,#1d2026);min-width:0;}',
  '.rt-activity-group[data-state="running"]{border-color:color-mix(in srgb,var(--rt-accent) 45%,var(--dsw-alias-border-l2,#30343b));}',
  '.rt-activity-group-head{display:flex;align-items:center;gap:6px;width:100%;padding:7px 9px;border:0;background:color-mix(in srgb,var(--dsw-alias-bg-layer-2,#252932) 55%,transparent);color:inherit;font:inherit;font-size:12px;text-align:left;cursor:pointer;min-width:0;}',
  '.rt-activity-group-head:hover{background:var(--dsw-alias-bg-layer-2,#252932);}',
  '.rt-activity-group-head:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#7aa2ff);outline-offset:-2px;}',
  '.rt-activity-group-head strong{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}',
  '.rt-activity-group-count{display:inline-flex;align-items:center;justify-content:center;min-width:18px;padding:0 5px;border-radius:999px;background:var(--dsw-alias-bg-layer-1,#1d2026);border:1px solid var(--dsw-alias-border-l2,#30343b);font-size:11.5px;font-variant-numeric:tabular-nums;}',
  '.rt-activity-group-body{padding:6px 7px 7px;display:flex;flex-direction:column;gap:5px;min-width:0;}',
  '.rt-activity-state-dot{width:8px;height:8px;border-radius:999px;flex:none;background:var(--dsw-alias-state-idle-primary,#6b7280);}',
  '.rt-activity-state-dot.running{background:var(--dsw-alias-brand-primary,#4f8cff);box-shadow:0 0 0 3px color-mix(in srgb,var(--dsw-alias-brand-primary,#4f8cff) 22%,transparent);}',
  '.rt-activity-state-dot.completed{background:var(--dsw-alias-state-success-primary,#2f9e6b);}',
  '.rt-activity-state-dot.failed{background:var(--dsw-alias-state-error-primary,#e5484d);}',
  '.rt-activity-state-dot.planned{background:var(--dsw-alias-state-warn-primary,#e0a030);}',
  '.rt-activity-subgroup{display:flex;flex-direction:column;gap:4px;min-width:0;}',
  '.rt-activity-subgroup-title{display:flex;align-items:center;gap:5px;font-size:11.5px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--dsw-alias-label-secondary,#9aa0aa);padding:2px 1px;}',
  '.rt-activity-row{border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:8px;padding:7px 8px;background:var(--dsw-alias-bg-layer-1,#1d2026);min-width:0;}',
  '.rt-activity-row.rt-activity-planned{border-style:dashed;background:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 5%,var(--dsw-alias-bg-layer-1,#1d2026));}',
  '.rt-finding-filters{display:flex;align-items:center;gap:4px;flex-wrap:wrap;min-width:0;}',
  '.rt-finding-filters .rt-select{width:auto;font-size:11.5px;max-width:100%;}',
  '.rt-finding-dims{display:flex;align-items:center;gap:4px;flex-wrap:wrap;margin-top:5px;min-width:0;}',
  '.rt-dim-badge{display:inline-flex;align-items:center;gap:4px;padding:0 6px;border-radius:999px;border:1px solid var(--dsw-alias-border-l2,#30343b);background:var(--dsw-alias-bg-layer-2,#252932);font-size:11px;white-space:nowrap;}',
  '.rt-dim-badge .rt-dot{width:5px;height:5px;}',
  '.rt-dim-badge[data-dim="verification"][data-value="verified"]{border-color:color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 55%,transparent);color:var(--rt-ok-text);}',
  '.rt-dim-badge[data-dim="verification"][data-value="unverified"]{border-color:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 55%,transparent);color:var(--rt-warn-text);}',
  '.rt-dim-badge[data-dim="exploitability"][data-value="exploitable"]{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 55%,transparent);color:var(--rt-err-text);}',
  '.rt-dim-badge[data-dim="exploitability"][data-value="not-exploitable"]{border-color:color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 55%,transparent);color:var(--rt-ok-text);}',
  '.rt-dim-badge[data-dim="exploitation"][data-value="exploited"]{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 55%,transparent);color:var(--rt-err-text);}',
  '.rt-dim-badge[data-dim="exploitation"][data-value="attempted"]{border-color:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 55%,transparent);color:var(--rt-warn-text);}',
  '.rt-legend{margin:0 10px 8px;border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:8px;padding:6px 8px;background:var(--dsw-alias-bg-layer-1,#1d2026);min-width:0;}',
  '.rt-legend summary{cursor:pointer;font-size:11.5px;font-weight:650;letter-spacing:.04em;text-transform:uppercase;color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '.rt-legend-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin-top:6px;min-width:0;}',
  '.rt-legend-col{display:flex;flex-direction:column;gap:3px;min-width:0;}',
  '.rt-legend-col>b{font-size:11.5px;color:var(--dsw-alias-label-primary,#e6e6e6);}',
  '.rt-legend-row{display:flex;align-items:flex-start;gap:4px;font-size:11px;color:var(--dsw-alias-label-secondary,#9aa0aa);min-width:0;}',
  '.rt-legend-row .rt-dim-badge{flex:none;}',
  '@container rt-root (max-width: 820px){.rt-scope-counts{grid-template-columns:repeat(2,minmax(0,1fr))}.rt-legend-grid{grid-template-columns:1fr}.rt-activity-groups{padding:7px 8px 12px}.rt-finding-filters .rt-select,.rt-activity-toolbar .rt-select{flex:1 1 120px}.rt-asset-filters{width:100%}}',
  '@container rt-root (max-width: 420px){.rt-scope-actions .rt-btn{flex:1 1 100%;justify-content:center}.rt-scope-counts{grid-template-columns:repeat(2,minmax(0,1fr));gap:4px}.rt-legend{margin:0 8px 7px}.rt-activity-group-head{padding:6px 7px;font-size:11.5px}.rt-activity-toolbar .rt-select,.rt-finding-filters .rt-select{flex:1 1 100%;width:100%}.rt-finding-dims{gap:3px}.rt-asset-filters .rt-kind-filter{padding:2px 6px}.rt-scope-status{padding:7px 8px}}',
  '@media (prefers-reduced-motion:reduce){.rt-activity-group-head,.rt-kind-filter,.rt-dim-badge{transition:none!important}}',

  /* ---------- workflow quality: activity preview, audit, team, report, assets ---------- */
  '.rt-activity-preview{display:flex;flex-direction:column;gap:5px;padding:7px 9px 8px;min-width:0;}',
  '.rt-activity-preview-note{font-size:11px;color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '.rt-activity-showall{display:flex;align-items:center;justify-content:center;gap:5px;width:100%;min-height:28px;padding:5px 8px;border:1px dashed var(--dsw-alias-border-l2,#30343b);border-radius:7px;background:transparent;color:inherit;font:inherit;font-size:11.5px;cursor:pointer;}',
  '.rt-activity-showall:hover{background:var(--dsw-alias-bg-layer-2,#252932);}',
  '.rt-activity-showall:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#7aa2ff);outline-offset:-2px;}',
  '.rt-audit{display:flex;flex-direction:column;min-width:0;}',
  '.rt-audit-head{display:flex;align-items:center;gap:6px;flex-wrap:wrap;padding:8px 10px;border-bottom:1px solid var(--dsw-alias-border-l2,#30343b);position:sticky;top:0;z-index:9;background:var(--dsw-specific-sidebar-fill,var(--dsw-alias-bg-base,#16181d));min-width:0;}',
  '.rt-audit-exports{display:flex;align-items:center;gap:4px;flex-wrap:wrap;min-width:0;}',
  '.rt-audit-toolbar{display:flex;align-items:center;gap:5px;flex-wrap:wrap;padding:7px 10px;border-bottom:1px solid var(--dsw-alias-border-l2,#30343b);min-width:0;}',
  '.rt-audit-toolbar .rt-input{flex:1 1 150px;min-width:0;font-size:11.5px;}',
  '.rt-audit-toolbar .rt-select{width:auto;max-width:100%;font-size:11.5px;}',
  '.rt-audit-groups{display:flex;flex-direction:column;gap:7px;padding:8px 10px 14px;min-width:0;}',
  '.rt-audit-group{border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:9px;overflow:hidden;background:var(--dsw-alias-bg-layer-1,#1d2026);min-width:0;}',
  '.rt-audit-group-head{display:flex;align-items:center;gap:6px;width:100%;min-height:28px;padding:6px 9px;border:0;background:color-mix(in srgb,var(--dsw-alias-bg-layer-2,#252932) 55%,transparent);color:inherit;font:inherit;font-size:11.5px;font-weight:650;text-align:left;cursor:pointer;min-width:0;overflow-wrap:anywhere;}',
  '.rt-audit-group-head:hover{background:var(--dsw-alias-bg-layer-2,#252932);}',
  '.rt-audit-group-head:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#7aa2ff);outline-offset:-2px;}',
  '.rt-audit-entry{border-top:1px solid var(--dsw-alias-border-l1,#2a2e36);}',
  '.rt-audit-entry>summary{display:flex;align-items:center;gap:6px;flex-wrap:wrap;padding:6px 9px;cursor:pointer;font-size:11.5px;list-style:none;min-width:0;}',
  '.rt-audit-entry>summary::-webkit-details-marker{display:none;}',
  '.rt-audit-entry>summary:hover{background:color-mix(in srgb,var(--dsw-alias-bg-layer-2,#252932) 60%,transparent);}',
  '.rt-audit-entry>summary:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#7aa2ff);outline-offset:-2px;}',
  '.rt-audit-entry[open]>summary{background:color-mix(in srgb,var(--dsw-alias-bg-layer-2,#252932) 75%,transparent);}',
  '.rt-audit-time{font-variant-numeric:tabular-nums;color:var(--dsw-alias-label-secondary,#9aa0aa);flex:none;}',
  '.rt-audit-action{min-width:0;flex:1 1 120px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}',
  '.rt-audit-entry-body{display:flex;flex-direction:column;gap:6px;padding:7px 9px 9px;border-top:1px dashed var(--dsw-alias-border-l1,#2a2e36);min-width:0;}',
  '.rt-audit-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:5px 10px;min-width:0;}',
  '.rt-audit-field{display:grid;grid-template-columns:74px minmax(0,1fr);gap:6px;font-size:11.5px;min-width:0;}',
  '.rt-audit-field>span:first-child{color:var(--dsw-alias-label-secondary,#9aa0aa);font-size:11px;text-transform:uppercase;letter-spacing:.04em;min-width:0;overflow-wrap:anywhere;}',
  '.rt-audit-field>span:last-child{overflow-wrap:anywhere;}',
  '.rt-audit-json{margin:0;max-height:240px;overflow:auto;padding:6px 7px;border-radius:6px;background:var(--dsw-alias-bg-layer-2,#252932);font-size:11px;line-height:1.45;white-space:pre-wrap;word-break:break-word;}',
  '.rt-team-summary{padding:8px 10px;border-bottom:1px solid var(--dsw-alias-border-l1,#2a2e36);min-width:0;}',
  '.rt-team-counts{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:4px;margin-top:5px;min-width:0;}',
  '.rt-team-count{display:flex;flex-direction:column;gap:1px;padding:4px 6px;border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:7px;background:var(--dsw-alias-bg-layer-1,#1d2026);min-width:0;}',
  '.rt-team-count>b{font-size:13px;font-variant-numeric:tabular-nums;}',
  '.rt-team-count>span{font-size:11px;letter-spacing:.04em;text-transform:uppercase;color:var(--dsw-alias-label-secondary,#9aa0aa);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}',
  '.rt-team-count[data-tone="warn"]{border-color:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 50%,transparent);}',
  '.rt-team-count[data-tone="danger"]{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 50%,transparent);color:var(--rt-err-text);}',
  '.rt-team-waves{display:flex;flex-direction:column;gap:5px;margin-top:7px;min-width:0;}',
  '.rt-team-wave{display:flex;align-items:flex-start;gap:6px;font-size:11.5px;min-width:0;}',
  '.rt-team-wave>b{flex:0 0 auto;color:var(--dsw-alias-label-secondary,#9aa0aa);font-weight:650;}',
  '.rt-team-wave-items{display:flex;align-items:center;gap:3px;flex-wrap:wrap;min-width:0;}',
  '.rt-team-attention{display:flex;flex-direction:column;gap:4px;margin-top:6px;min-width:0;}',
  '.rt-team-attention-row{display:flex;align-items:flex-start;gap:6px;font-size:11.5px;padding:4px 1px;min-width:0;}',
  '.rt-team-attention-row:first-child{border-top:0;}',
  '.rt-team-attention-row>span:last-child{min-width:0;overflow-wrap:anywhere;}',
  '.rt-team-dep{font-size:11.5px;padding:3px 7px;border-left:2px solid var(--dsw-alias-state-error-primary,#e5484d);border-radius:0 6px 6px 0;background:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 8%,transparent);overflow-wrap:anywhere;}',
  '.rt-team-dep[data-state="done"]{border-left-color:var(--dsw-alias-state-success-primary,#2f9e6b);background:color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 8%,transparent);}',
  '.rt-team-dep[data-state="missing"]{border-left-color:var(--dsw-alias-state-warn-primary,#e0a030);background:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 10%,transparent);}',
  '.rt-team-reason{font-size:11.5px;color:var(--rt-err-text);overflow-wrap:anywhere;}',
  '.rt-team-help{border:1px dashed var(--dsw-alias-border-l2,#30343b);border-radius:7px;background:color-mix(in srgb,var(--dsw-alias-bg-layer-2,#252932) 55%,transparent);margin-top:6px;min-width:0;}',
  '.rt-team-help>summary{display:flex;align-items:center;gap:5px;padding:4px 7px;font-size:11.5px;font-weight:650;cursor:pointer;list-style:none;}',
  '.rt-team-help>summary::-webkit-details-marker{display:none;}',
  '.rt-team-help>summary:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#7aa2ff);outline-offset:-2px;}',
  '.rt-team-help-body{padding:0 7px 6px;font-size:11.5px;line-height:1.45;color:var(--dsw-alias-label-secondary,#9aa0aa);overflow-wrap:anywhere;}',
  '.rt-team-card{gap:5px;padding:8px 9px;}',
  '.rt-team-card[data-status="blocked"]{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 45%,transparent);}',
  '.rt-team-card[data-status="in_progress"]{border-color:color-mix(in srgb,var(--rt-accent) 40%,transparent);}',
  '.rt-team-card-head strong{white-space:normal;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;line-height:1.3;}',
  '.rt-team-err{white-space:pre-wrap;overflow-wrap:anywhere;}',
  '.rt-report-actions{position:sticky;top:0;z-index:9;display:flex;align-items:center;gap:6px;flex-wrap:wrap;padding:8px 10px;margin-bottom:6px;border-bottom:1px solid var(--dsw-alias-border-l2,#30343b);background:var(--dsw-specific-sidebar-fill,var(--dsw-alias-bg-base,#16181d));min-width:0;}',
  '.rt-report-actions .rt-select{width:auto;max-width:100%;}',
  '.rt-report-reason{flex:1 1 150px;min-width:0;font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);overflow-wrap:anywhere;}',
  '.rt-report-progress{font-size:11.5px;color:var(--rt-warn-text);}',
  '.rt-report-dash{display:flex;flex-direction:column;gap:8px;padding:0 10px 12px;min-width:0;}',
  '.rt-report-card{border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:9px;background:var(--dsw-alias-bg-layer-1,#1d2026);padding:8px 9px;display:flex;flex-direction:column;gap:6px;min-width:0;}',
  '.rt-report-card-head{display:flex;align-items:center;gap:6px;min-width:0;}',
  '.rt-report-card-title{font-size:11.5px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:var(--dsw-alias-label-secondary,#9aa0aa);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
  '.rt-report-grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;min-width:0;}',
  '.rt-report-kv{display:grid;grid-template-columns:minmax(64px,88px) minmax(0,1fr);gap:2px 8px;font-size:11.5px;min-width:0;}',
  '.rt-report-kv dt{color:var(--dsw-alias-label-secondary,#9aa0aa);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
  '.rt-report-kv dd{margin:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;}',
  '.rt-report-kv dd.wrap{white-space:normal;line-height:1.35;}',
  '.rt-report-sev{display:flex;flex-direction:column;gap:4px;min-width:0;}',
  '.rt-report-sev-row{display:grid;grid-template-columns:minmax(52px,72px) minmax(0,1fr) 26px;align-items:center;gap:6px;font-size:11px;min-width:0;}',
  '.rt-report-sev-label{color:var(--dsw-alias-label-secondary,#9aa0aa);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
  '.rt-report-sev-track{height:6px;border-radius:999px;background:var(--dsw-alias-bg-layer-2,#252932);overflow:hidden;}',
  '.rt-report-sev-fill{display:block;height:100%;border-radius:999px;}',
  '.rt-report-sev-num{text-align:right;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;}',
  '.rt-report-dims{display:flex;flex-wrap:wrap;gap:4px;}',
  '.rt-report-stat{display:flex;align-items:baseline;gap:5px;padding:3px 7px;border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:7px;background:var(--dsw-alias-bg-layer-2,#252932);font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);min-width:0;}',
  '.rt-report-stat strong{font-size:12px;color:var(--dsw-alias-label-primary,#e6e6e6);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;}',
  '.rt-report-topo{position:relative;border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:7px;background:var(--dsw-alias-bg-base,#16181d);overflow:hidden;min-height:84px;}',
  '.rt-report-topo svg{display:block;width:100%;height:auto;max-height:150px;}',
  '.rt-report-topo-empty{padding:20px 10px;text-align:center;font-size:11px;color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '.rt-report-format-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px;min-width:0;}',
  '.rt-report-format{display:flex;flex-direction:column;gap:2px;align-items:flex-start;padding:6px 7px;border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:7px;background:var(--dsw-alias-bg-layer-2,#252932);color:inherit;font-size:11px;text-align:left;cursor:pointer;min-width:0;width:100%;}',
  '.rt-report-format:hover{border-color:var(--dsw-alias-border-l1,#3a3f48);}',
  '.rt-report-format:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#7aa2ff);outline-offset:-2px;}',
  '.rt-report-format[data-selected="true"]{border-color:color-mix(in srgb,var(--dsw-alias-brand-primary,#4f8cff) 55%,transparent);background:color-mix(in srgb,var(--dsw-alias-brand-primary,#4f8cff) 12%,var(--dsw-alias-bg-layer-2,#252932));}',
  '.rt-report-format[data-status="ready"] .rt-report-format-state{color:var(--rt-ok-text);}',
  '.rt-report-format[data-status="pending"] .rt-report-format-state{color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '.rt-report-format[data-status="locked"] .rt-report-format-state{color:var(--rt-warn-text);}',
  '.rt-report-format-name{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:700;letter-spacing:.04em;}',
  '.rt-report-format-state{font-size:11.5px;white-space:nowrap;}',
  '.rt-report-format-size{font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;}',
  '.rt-report-check{display:flex;align-items:center;gap:6px;font-size:11.5px;min-width:0;}',
  '.rt-report-check .rt-report-check-icon{display:inline-flex;width:15px;height:15px;flex:none;align-items:center;justify-content:center;border-radius:999px;}',
  '.rt-report-check[data-ok="true"] .rt-report-check-icon{color:var(--rt-ok-text);background:color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 18%,transparent);}',
  '.rt-report-check[data-ok="false"] .rt-report-check-icon{color:var(--rt-warn-text);background:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 18%,transparent);}',
  '.rt-report-check span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}',
  '.rt-report-badge{display:inline-flex;align-items:center;gap:4px;font-size:11.5px;font-weight:700;padding:1px 6px;border-radius:999px;border:1px solid transparent;white-space:nowrap;}',
  '.rt-report-badge.ok{color:var(--rt-ok-text);border-color:color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 45%,transparent);background:color-mix(in srgb,var(--dsw-alias-state-success-primary,#2f9e6b) 14%,transparent);}',
  '.rt-report-badge.warn{color:var(--rt-warn-text);border-color:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 45%,transparent);background:color-mix(in srgb,var(--dsw-alias-state-warn-primary,#e0a030) 14%,transparent);}',
  '.rt-report-actions .rt-report-reason{flex:1 1 100%;font-size:11.5px;line-height:1.35;color:var(--dsw-alias-label-secondary,#9aa0aa);min-width:0;}',
  '.rt-asset-card{cursor:pointer;transition:border-color 120ms ease,background 120ms ease;}',
  '.rt-asset-card:hover{border-color:color-mix(in srgb,var(--rt-accent) 45%,var(--dsw-alias-border-l2,#30343b));}',
  '.rt-asset-card:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#7aa2ff);outline-offset:1px;}',
  '.rt-asset-open{flex:none;font-size:11px;color:var(--rt-accent);}',
  '.rt-asset-detail{display:flex;flex-direction:column;gap:8px;min-width:0;}',
  '.rt-asset-value{display:flex;align-items:center;gap:6px;flex-wrap:wrap;padding:6px 8px;border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:7px;background:var(--dsw-alias-bg-layer-2,#252932);font-family:var(--dsw-alias-font-mono,ui-monospace,monospace);font-size:11.5px;overflow-wrap:anywhere;word-break:break-all;}',
  '.rt-asset-value>span:first-child{flex:1 1 120px;min-width:0;}',
  '.rt-asset-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:5px 10px;min-width:0;}',
  '.rt-asset-field{display:grid;grid-template-columns:78px minmax(0,1fr);gap:6px;font-size:11.5px;min-width:0;}',
  '.rt-asset-field>span:first-child{color:var(--dsw-alias-label-secondary,#9aa0aa);font-size:11px;text-transform:uppercase;letter-spacing:.04em;min-width:0;overflow-wrap:anywhere;}',
  '.rt-asset-field>span:last-child{overflow-wrap:anywhere;}',
  '.rt-asset-links{display:flex;flex-direction:column;gap:3px;font-size:11.5px;min-width:0;}',
  '.rt-asset-link{display:flex;align-items:center;gap:5px;padding:3px 6px;border:1px solid var(--dsw-alias-border-l1,#2a2e36);border-radius:6px;background:var(--dsw-alias-bg-layer-1,#1d2026);overflow-wrap:anywhere;min-width:0;}',
  '.rt-team-deps{display:flex;flex-direction:column;gap:3px;min-width:0;}',
  '.rt-team-reasons{display:flex;flex-direction:column;gap:2px;min-width:0;}',
  '.rt-team-deliverable{overflow-wrap:anywhere;}',
  /* Kanban board, filters, owner matrix and bubble chart */
  '.rt-team-filterbar{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;align-items:end;margin-top:6px;min-width:0;}',
  '.rt-team-filter{display:flex;flex-direction:column;gap:3px;font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);min-width:0;}',
  '.rt-team-filter-search{grid-column:1/-1;}',
  '.rt-team-filter .rt-input,.rt-team-filter .rt-select{font-size:11.5px;min-width:0;}',
  '.rt-team-filterbar>.rt-btn{align-self:end;}',
  '.rt-team-board{display:grid;grid-template-columns:repeat(5,minmax(142px,1fr));gap:7px;margin-top:8px;align-items:start;min-width:0;}',
  '.rt-team-column{border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:8px;background:color-mix(in srgb,var(--dsw-alias-bg-layer-1,#1d2026) 72%,transparent);min-width:0;display:flex;flex-direction:column;}',
  '.rt-team-column-head{display:flex;align-items:center;gap:5px;padding:5px 7px;border-bottom:1px solid var(--dsw-alias-border-l1,#30343b);font-size:11.5px;min-width:0;}',
  '.rt-team-column-head strong{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:11.5px;text-transform:uppercase;letter-spacing:.04em;}',
  '.rt-team-column-body{display:flex;flex-direction:column;gap:6px;padding:6px;min-height:34px;min-width:0;}',
  '.rt-team-column-empty{font-size:11.5px;padding:6px 2px;text-align:center;}',
  '.rt-team-task{cursor:pointer;}',
  '.rt-team-task:hover{background:var(--dsw-alias-bg-layer-2,#252932);}',
  '.rt-team-task:focus-visible,.rt-team-bubble:focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#4f8cff);outline-offset:1px;}',
  '.rt-team-task[data-stuck="true"]{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 52%,transparent);}',
  '.rt-team-id{color:var(--dsw-alias-label-tertiary,#858e9d);flex:none;}',
  '.rt-team-owner[data-unassigned="true"]{border-style:dashed;color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '.rt-team-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:4px;margin-top:5px;min-width:0;}',
  '.rt-team-metric{display:flex;flex-direction:column;gap:1px;padding:4px 6px;border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:7px;background:var(--dsw-alias-bg-layer-1,#1d2026);min-width:0;}',
  '.rt-team-metric>b{font-size:13px;font-variant-numeric:tabular-nums;}',
  '.rt-team-metric>span{font-size:11.5px;letter-spacing:.04em;text-transform:uppercase;color:var(--dsw-alias-label-secondary,#9aa0aa);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}',
  '.rt-team-metric>em{font-style:normal;font-size:11.5px;color:var(--dsw-alias-label-tertiary,#858e9d);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:100%;}',
  '.rt-team-metric[data-tone="danger"]{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary,#e5484d) 50%,transparent);color:var(--rt-err-text);}',
  '.rt-team-owners{display:flex;align-items:center;gap:5px;flex-wrap:wrap;margin-top:7px;font-size:11.5px;min-width:0;}',
  '.rt-team-owner-chip{display:inline-flex;align-items:center;gap:4px;padding:2px 6px;border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:999px;background:var(--dsw-alias-bg-layer-1,#1d2026);min-width:0;max-width:100%;}',
  '.rt-team-avatar{display:inline-flex;align-items:center;justify-content:center;width:20px;height:20px;border-radius:999px;background:color-mix(in srgb,var(--rt-accent) 22%,var(--dsw-alias-bg-layer-2,#252932));color:var(--dsw-alias-label-primary,#eef0f4);font-size:11.5px;font-weight:700;flex:none;}',
  '.rt-team-owner-name{font-weight:600;overflow-wrap:anywhere;min-width:0;}',
  '.rt-team-chart-hint{font-size:11.5px;line-height:1.45;margin-bottom:5px;overflow-wrap:anywhere;}',
  '.rt-team-chart-wrap{border:1px solid var(--dsw-alias-border-l2,#30343b);border-radius:8px;background:var(--dsw-alias-bg-layer-1,#1d2026);padding:4px;min-width:0;}',
  '.rt-team-chart{display:block;width:100%;height:auto;max-height:270px;}',
  '.rt-team-bubble{cursor:pointer;outline:none;}',
  '.rt-team-bubble circle{transition:stroke-width .12s ease-out;}',
  '.rt-team-bubble:hover circle,.rt-team-bubble:focus-visible circle{stroke-width:2.5;}',
  '.rt-team-chart-legend{display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:11.5px;color:var(--dsw-alias-label-secondary,#9aa0aa);padding:5px 3px 2px;min-width:0;}',
  '.rt-team-legend-item{display:inline-flex;align-items:center;gap:4px;min-width:0;}',
  '.rt-team-legend-swatch{width:9px;height:9px;border-radius:999px;flex:none;}',
  '.rt-team-legend-dashed{background:transparent;border:1px dashed var(--dsw-alias-state-warn-primary,#e0a030);}',
  '.rt-team-empty{display:flex;flex-direction:column;gap:3px;padding:10px 4px;font-size:12px;color:var(--dsw-alias-label-secondary,#9aa0aa);}',
  '@container rt-root (max-width: 820px){.rt-team-board{grid-template-columns:repeat(2,minmax(0,1fr))}.rt-team-filterbar{grid-template-columns:repeat(3,minmax(0,1fr))}.rt-team-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.rt-team-chart{max-height:none}}',
  '@container rt-root (max-width: 420px){.rt-team-board{grid-template-columns:1fr}.rt-team-filterbar{grid-template-columns:repeat(2,minmax(0,1fr))}.rt-team-filter-search{grid-column:1/-1}.rt-team-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.rt-team-column-head strong{white-space:normal}.rt-team-chart-wrap{overflow-x:auto}.rt-team-chart{min-width:520px}}',
  '@container rt-root (max-width: 820px){.rt-team-counts{grid-template-columns:repeat(3,minmax(0,1fr))}.rt-audit-grid,.rt-asset-grid{grid-template-columns:1fr}.rt-audit-toolbar .rt-select{flex:1 1 110px}}',
  '@container rt-root (max-width: 420px){.rt-team-counts{grid-template-columns:repeat(2,minmax(0,1fr))}.rt-phasebar{display:none!important}.rt-report-grid2{grid-template-columns:1fr}.rt-report-format-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.rt-report-kv{grid-template-columns:minmax(84px,96px) minmax(0,1fr)}.rt-report-kv dt{white-space:normal;line-height:1.25}.rt-report-dash{padding:0 8px 10px}.rt-report-actions{padding:7px 8px}.rt-report-actions .rt-btn,.rt-report-actions .rt-select{flex:1 1 auto}.rt-audit-head{padding:7px 8px}.rt-audit-exports{width:100%}.rt-audit-exports .rt-btn{flex:1 1 auto;justify-content:center}.rt-audit-toolbar .rt-input,.rt-audit-toolbar .rt-select{flex:1 1 100%;width:100%}.rt-asset-field,.rt-audit-field{grid-template-columns:78px minmax(0,1fr)}.rt-activity-showall{min-height:30px}}',

].join('\n')

/* -------------------------------- primitives ------------------------------ */

RT.StyleTag = function () {
  return React.createElement('style', { 'data-redteam-styles': 'true' }, RT.css)
}

RT.Btn = function (props) {
  var cls = 'rt-btn' + (props.variant ? ' ' + props.variant : '') + (props.size === 'sm' ? ' sm' : '') + (props.icon ? ' icon' : '') + (props.className ? ' ' + props.className : '')
  var attributes = {
    type: 'button',
    className: cls,
    onClick: props.onClick,
    disabled: props.disabled,
    title: props.title,
    'aria-label': props.ariaLabel || props.title,
    'aria-expanded': props.ariaExpanded,
    'aria-haspopup': props.ariaHasPopup,
    'aria-busy': props.ariaBusy,
    style: props.style,
  }
  if (props.data && typeof props.data === 'object') {
    Object.keys(props.data).forEach(function (name) { attributes[name] = props.data[name] })
  }
  return React.createElement(
    'button',
    attributes,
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

/* ===== 10-flow.js ===== */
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

/* ===== 20-ui.js ===== */
/* Red Team sidebar — status, phases, activity, findings, assets, approvals. */

var h20 = RT.h
var t20 = RT.t

/* --------------------------- workflow helpers ---------------------------- */

var RT_ACTIVITY_STATES = ['planned', 'running', 'completed', 'failed']
var RT_FINDING_VERIFICATION = ['verified', 'unverified']
var RT_FINDING_EXPLOITABILITY = ['exploitable', 'not-exploitable', 'unknown']
var RT_FINDING_EXPLOITATION = ['exploited', 'not-exploited', 'attempted', 'not-attempted']

/** A tool run falls into exactly one operator-facing state group. */
function rtRunState(run) {
  var status = String(run && run.status || '').toLowerCase()
  if (status === 'running') return 'running'
  if (status === 'pending' || status === 'queued' || status === 'scheduled') return 'planned'
  if (status === 'ok' || status === 'success' || status === 'done' || status === 'completed') return 'completed'
  return 'failed'
}

/** Queued work that a worker already picked up counts as active. */
function rtRunActive(status) {
  var value = String(status || '').toLowerCase()
  return value === 'in_progress' || value === 'in-progress' || value === 'running' || value === 'active' || value === 'review'
}

/** Clear label for a raw engine status, tolerant of statuses this UI predates. */
function rtRunStatusLabel(lang, status) {
  var key = 'activity.status.' + String(status || 'pending')
  var label = t20(lang, key)
  return label === key ? String(status || '') : label
}

function rtRunStateLabel(lang, state) {
  return t20(lang, 'activity.state.' + state)
}

function rtFirstTool(tools) {
  if (Array.isArray(tools) && tools.length) return String(tools[0] || '').trim()
  var text = String(tools || '').trim()
  return text
}

function rtTaskList(snapshot) {
  var team = snapshot && (snapshot.teamStatus || snapshot.team)
  var tasks = team && team.tasks
  if (Array.isArray(tasks)) return tasks
  if (tasks && typeof tasks === 'object') return Object.keys(tasks).map(function (key) { return tasks[key] })
  return []
}

/**
 * Work the plan or Team board has queued but no tool has run for yet. The
 * snapshot contract is optional: `plannedRuns` wins, then plan steps and team
 * tasks are adapted to the same row shape so Activity can show the full flow.
 */
function rtPlannedRuns(snapshot, lang) {
  var out = []
  var seen = {}
  function push(entry) {
    if (!entry || !entry.id || seen[entry.id]) return
    seen[entry.id] = true
    out.push(entry)
  }
  var explicit = snapshot && Array.isArray(snapshot.plannedRuns) ? snapshot.plannedRuns : []
  var hasExplicit = explicit.length > 0
  explicit.forEach(function (item, index) {
    if (!item || typeof item !== 'object') return
    push({
      id: 'planned:' + String(item.id || index),
      tool: String(item.tool || item.name || rtFirstTool(item.tools) || 'planned'),
      command: String(item.command || item.detail || item.objective || item.title || ''),
      phase: String(item.phase || ''),
      target: String(item.target || ''),
      workerId: String(item.workerId || item.owner || 'root'),
      status: String(item.status || 'pending'),
      active: rtRunActive(item.status),
      planned: true,
      state: 'planned',
      source: 'plannedRuns',
      sourceLabel: t20(lang, 'activity.queued'),
      queuedAt: item.createdAt || item.queuedAt || '',
    })
  })
  var plan = snapshot && snapshot.plan
  if (!hasExplicit && plan && Array.isArray(plan.steps) && plan.status !== 'closed') {
    plan.steps.forEach(function (step) {
      if (!step || step.status === 'done' || step.status === 'skipped' || step.status === 'blocked') return
      push({
        id: 'plan:' + String(step.id),
        tool: rtFirstTool(step.tools) || '—',
        command: String(step.objective || ''),
        phase: String(step.phase || ''),
        target: '',
        workerId: String(step.owner || 'root'),
        status: String(step.status || 'pending'),
        active: rtRunActive(step.status),
        planned: true,
        state: 'planned',
        source: 'plan',
        sourceLabel: t20(lang, 'activity.planStep'),
        queuedAt: step.createdAt || '',
      })
    })
  }
  if (!hasExplicit) rtTaskList(snapshot).forEach(function (task, index) {
    if (!task || typeof task !== 'object') return
    var status = String(task.status || '').toLowerCase()
    if (status === 'done' || status === 'completed' || status === 'closed' || status === 'cancelled' || status === 'skipped') return
    var tool = rtFirstTool(task.tools || task.tool) || String(task.role || task.title || 'task')
    push({
      id: 'task:' + String(task.id || index),
      tool: tool,
      command: String(task.title || task.objective || task.description || ''),
      phase: String(task.phase || ''),
      target: String(task.target || ''),
      workerId: String(task.owner || task.role || 'root'),
      status: String(task.status || 'pending'),
      active: rtRunActive(task.status),
      planned: true,
      state: 'planned',
      source: 'team',
      sourceLabel: t20(lang, 'activity.teamTask'),
      queuedAt: task.createdAt || '',
    })
  })
  return out.slice(0, 80)
}

/**
 * Planned work is low-signal until something is moving, so its group starts
 * collapsed unless a run is active; finished groups stay closed and only their
 * latest entry is previewed. The operator can always toggle a group open.
 */
function rtActivityDefaultCollapsed(items, counts) {
  var active = (counts.running || 0) > 0
  if (!active) {
    for (var index = 0; index < items.length; index += 1) {
      if (items[index] && items[index].active) { active = true; break }
    }
  }
  return { planned: !active, running: false, completed: true, failed: true }
}

/** Activity rows in display order: planned work first, then newest real runs. */
function rtActivityItems(snapshot, lang) {
  var items = rtPlannedRuns(snapshot, lang)
  var runs = Array.isArray(snapshot && snapshot.toolRuns) ? snapshot.toolRuns : []
  runs.slice().reverse().forEach(function (run) {
    if (!run) return
    items.push(Object.assign({}, run, { state: rtRunState(run), planned: false }))
  })
  return items
}

function rtActivityGroupKey(item) {
  if (item.state === 'planned') return 'planned'
  return item.state || 'failed'
}

function rtActivitySubkey(item, dimension) {
  if (!dimension || dimension === 'none') return ''
  if (dimension === 'phase') return String(item.phase || '')
  if (dimension === 'target') return String(item.target || '')
  if (dimension === 'tool') return String(item.tool || '')
  if (dimension === 'worker') return String(item.workerId || 'root')
  return ''
}

/* Three independent finding dimensions. Underscore spellings are accepted so
 * an engine that emits `not_exploitable` still renders without a code change. */
function rtNormalizeDimension(value, allowed, fallback) {
  var raw = String(value || '').trim().toLowerCase().replace(/_/g, '-')
  return allowed.indexOf(raw) >= 0 ? raw : fallback
}

function rtFindingDims(node) {
  var meta = node && node.meta && typeof node.meta === 'object' ? node.meta : {}
  var status = String(node && node.status || '')
  return {
    verification: rtNormalizeDimension(
      meta.verification,
      RT_FINDING_VERIFICATION,
      status === 'verified' || status === 'exploited' ? 'verified' : 'unverified',
    ),
    exploitability: rtNormalizeDimension(
      meta.exploitability,
      RT_FINDING_EXPLOITABILITY,
      status === 'exploited' ? 'exploitable' : 'unknown',
    ),
    exploitation: rtNormalizeDimension(
      meta.exploitation,
      RT_FINDING_EXPLOITATION,
      status === 'exploited' ? 'exploited' : 'not-attempted',
    ),
  }
}

function rtDimensionValues(dimension) {
  if (dimension === 'verification') return RT_FINDING_VERIFICATION
  if (dimension === 'exploitability') return RT_FINDING_EXPLOITABILITY
  return RT_FINDING_EXPLOITATION
}

function rtDimensionBadge(lang, dimension, value) {
  return h20('span', {
    className: 'rt-dim-badge',
    'data-dim': dimension,
    'data-value': value,
    title: t20(lang, 'findings.' + dimension) + ': ' + t20(lang, 'findings.' + dimension + '.' + value),
  },
    h20('span', { className: 'rt-dot', style: { background: rtDimensionColor(dimension, value) } }),
    t20(lang, 'findings.' + dimension + '.' + value),
  )
}

function rtDimensionColor(dimension, value) {
  if (dimension === 'verification') return value === 'verified' ? 'var(--dsw-alias-state-success-primary,#2f9e6b)' : 'var(--dsw-alias-state-warn-primary,#e0a030)'
  if (dimension === 'exploitability') return value === 'exploitable' ? 'var(--dsw-alias-state-error-primary,#e5484d)' : value === 'not-exploitable' ? 'var(--dsw-alias-state-success-primary,#2f9e6b)' : 'var(--dsw-alias-state-idle-primary,#6b7280)'
  return value === 'exploited' ? 'var(--dsw-alias-state-error-primary,#e5484d)' : value === 'attempted' ? 'var(--dsw-alias-state-warn-primary,#e0a030)' : 'var(--dsw-alias-state-idle-primary,#6b7280)'
}


/* --------------------------------- status --------------------------------- */

/**
 * Header overflow menu. Native <details> keeps the disclosure keyboard
 * accessible; Escape and an outside pointer close it again.
 */
RT.components.HeaderMore = function (props) {
  var React = RT.React
  var ref = React.useRef(null)
  var actions = props.actions || []
  React.useEffect(function () {
    if (typeof document === 'undefined') return undefined
    function close() {
      var node = ref.current
      if (node && node.open) node.open = false
    }
    function onPointer(event) {
      var node = ref.current
      if (node && node.open && !node.contains(event.target)) close()
    }
    function onKey(event) {
      var node = ref.current
      if (!node || !node.open || event.key !== 'Escape') return
      close()
      var trigger = node.querySelector ? node.querySelector('summary') : null
      if (trigger && typeof trigger.focus === 'function') trigger.focus()
    }
    document.addEventListener('pointerdown', onPointer)
    document.addEventListener('keydown', onKey)
    return function () {
      document.removeEventListener('pointerdown', onPointer)
      document.removeEventListener('keydown', onKey)
    }
  }, [])
  function choose(action) {
    return function () {
      if (ref.current) ref.current.open = false
      if (action && typeof action.onClick === 'function') action.onClick()
    }
  }
  function focusFirst(event) {
    if (!event.currentTarget.open) return
    var first = event.currentTarget.querySelector('[role="menuitem"]')
    if (first && typeof first.focus === 'function') first.focus()
  }
  function onMenuKey(event) {
    var items = Array.prototype.slice.call(event.currentTarget.querySelectorAll('[role="menuitem"]'))
    if (items.length === 0) return
    var active = event.currentTarget.ownerDocument ? event.currentTarget.ownerDocument.activeElement : null
    var index = items.indexOf(active)
    var next = null
    if (event.key === 'ArrowDown') next = index < items.length - 1 ? index + 1 : 0
    else if (event.key === 'ArrowUp') next = index > 0 ? index - 1 : items.length - 1
    else if (event.key === 'Home') next = 0
    else if (event.key === 'End') next = items.length - 1
    if (next === null) return
    event.preventDefault()
    items[next].focus()
  }
  return h20('details', { className: 'rt-more', ref: ref, onToggle: focusFirst },
    h20('summary', {
      className: 'rt-btn sm rt-toolbar-action rt-more-trigger',
      title: t20(props.lang, 'toolbar.more'),
      'aria-label': t20(props.lang, 'toolbar.more'),
      'aria-haspopup': 'menu',
    },
      h20('span', { className: 'rt-more-dots', 'aria-hidden': 'true' }, '···'),
      h20('span', { className: 'rt-btn-label' }, t20(props.lang, 'toolbar.moreShort')),
    ),
    h20('div', { className: 'rt-more-menu', role: 'menu', 'aria-label': t20(props.lang, 'toolbar.more'), onKeyDown: onMenuKey },
      actions.map(function (action) {
        return h20('button', {
          key: action.id,
          type: 'button',
          role: 'menuitem',
          className: 'rt-more-item',
          title: action.label,
          onClick: choose(action),
        },
          h20(RT.Icon, { name: action.icon, size: 14 }),
          h20('span', null, action.label),
        )
      }),
    ),
  )
}

RT.components.StatusBar = function (props) {
  var s = props.snapshot || {}
  var engagement = s.engagement || {}
  var scope = engagement.scope || {}
  var mode = engagement.mode === 'default' ? 'default' : 'safe'
  var roe = engagement.roe || {}
  var started = Boolean(engagement.startedAt)
  var pending = (s.approvals || []).filter(function (item) { return item.status === 'pending' }).length
  var findings = (s.findings || []).length
  var evidence = Number(s.evidence && s.evidence.count) || 0
  var scopeBits = [
    scope.targets && scope.targets.length ? scope.targets.length + ' ' + RT.plural(props.lang, scope.targets.length, ['target', 'targets'], ['цель', 'цели', 'целей']) : '',
    scope.cidrs && scope.cidrs.length ? scope.cidrs.length + ' ' + RT.plural(props.lang, scope.cidrs.length, ['CIDR', 'CIDRs'], ['CIDR', 'CIDR', 'CIDR']) : '',
    scope.domains && scope.domains.length ? scope.domains.length + ' ' + RT.plural(props.lang, scope.domains.length, ['domain', 'domains'], ['домен', 'домена', 'доменов']) : '',
  ].filter(Boolean).join(' · ')

  var secondary = [
    { id: 'tools', label: t20(props.lang, 'status.tools'), icon: 'bolt', onClick: props.onTools },
    { id: 'wordlists', label: t20(props.lang, 'status.wordlists'), icon: 'folder', onClick: props.onWordlists },
    { id: 'osint', label: t20(props.lang, 'status.osint'), icon: 'globe', onClick: props.onOsint },
    { id: 'browser', label: t20(props.lang, 'status.browser'), icon: 'graph', onClick: props.onBrowser },
    { id: 'api', label: t20(props.lang, 'api.title'), icon: 'list', onClick: props.onApi },
    { id: 'evidence', label: t20(props.lang, 'evidence.title'), icon: 'shield', onClick: props.onEvidence },
  ]

  function actionButton(action, extraClass) {
    return h20(RT.Btn, {
      size: 'sm',
      className: extraClass,
      title: action.label,
      ariaLabel: action.label,
      onClick: action.onClick,
    },
      h20(RT.Icon, { name: action.icon, size: 16 }),
      h20('span', { className: 'rt-btn-label' + (action.compactLabel ? ' rt-label-full' : '') }, action.label),
      action.compactLabel ? h20('span', { className: 'rt-btn-label rt-label-compact' }, action.compactLabel) : null,
    )
  }

  var modeLabel = mode === 'default' ? 'SAFE' : 'DEFAULT'

  return h20('div', { className: 'rt-header' },
    h20('div', { className: 'rt-title-row' },
      h20('span', { className: 'rt-title' }, t20(props.lang, 'app.title')),
      h20(RT.Badge, { tone: mode === 'default' ? 'default' : 'safe', title: t20(props.lang, mode === 'default' ? 'mode.defaultDesc' : 'mode.safeDesc') }, t20(props.lang, mode === 'default' ? 'status.mode.default' : 'status.mode.safe')),
      started ? h20(RT.Badge, { tone: 'neutral', title: t20(props.lang, 'status.engagement') }, engagement.id) : null,
      !started && (engagement.status === 'draft' || engagement.scopeSavedAt)
        ? h20(RT.Badge, { tone: 'neutral', title: t20(props.lang, 'scope.draftBadge') }, t20(props.lang, 'scope.draftBadge'))
        : null,
      pending ? h20('button', {
        type: 'button',
        className: 'rt-badge danger',
        style: { cursor: 'pointer' },
        onClick: props.onApprovals,
        title: t20(props.lang, 'approval.title'),
        'aria-label': t20(props.lang, 'approval.title') + ': ' + t20(props.lang, 'status.approvals', { n: pending }),
      }, t20(props.lang, 'status.approvals', { n: pending })) : null,
      h20('span', { className: 'rt-spacer' }),
      h20(RT.Toggle, {
        label: t20(props.lang, 'status.lang'),
        value: props.lang,
        options: [ { value: 'en', label: 'EN' }, { value: 'ru', label: 'RU' } ],
        onChange: props.onLang,
      }),
    ),
    h20('div', { className: 'rt-title-row' },
      h20('div', { className: 'rt-col', style: { minWidth: 0, flex: '1 1 auto' } },
        h20('div', { className: 'rt-sub', title: engagement.name || '' },
          engagement.name || t20(props.lang, 'status.noEngagement'),
          scopeBits ? ' · ' + scopeBits : '',
        ),
        h20('div', { className: 'rt-scope-line' },
          roe.accepted ? t20(props.lang, 'status.roeOk') : t20(props.lang, 'status.roeMissing'),
          ' · ',
          t20(props.lang, 'status.session') + ' ' + RT.fmt.shortId(s.sessionId || ''),
          !started && engagement.scopeSavedAt
            ? ' · ' + t20(props.lang, 'scope.lastSaved') + ' ' + RT.fmt.time(engagement.scopeSavedAt)
              + (engagement.scopeVersion ? ' · ' + t20(props.lang, 'scope.version', { n: engagement.scopeVersion }) : '')
            : '',
        ),
      ),
      h20('div', { className: 'rt-stats' },
        started ? h20('span', { className: 'rt-chip', title: t20(props.lang, 'findings.title') }, findings + ' ' + t20(props.lang, 'findings.title')) : null,
        started ? h20('span', { className: 'rt-chip', title: t20(props.lang, 'evidence.title') }, evidence + ' ' + t20(props.lang, 'evidence.title')) : null,
        h20('span', { className: 'rt-badge neutral', title: t20(props.lang, 'status.runtime') },
          s.toolState && s.toolState.runtime ? String(s.toolState.runtime).toUpperCase() : t20(props.lang, 'common.unknown'),
        ),
      ),
    ),
    h20('div', { className: 'rt-toolbar', role: 'toolbar', 'aria-label': t20(props.lang, 'toolbar.label') },
      actionButton({
        id: 'scope',
        label: started ? t20(props.lang, 'status.settings') : t20(props.lang, 'status.start'),
        compactLabel: t20(props.lang, 'status.scope'),
        icon: 'shield',
        onClick: props.onScope,
      }, 'rt-toolbar-primary' + (started ? '' : ' primary')),
      secondary.map(function (action) {
        return h20(RT.React.Fragment, { key: action.id }, actionButton(action, 'rt-toolbar-secondary rt-toolbar-action'))
      }),
      h20('span', { className: 'rt-spacer' }),
      actionButton({ id: 'mode', label: modeLabel, icon: mode === 'default' ? 'shield' : 'bolt', onClick: props.onMode }, 'rt-toolbar-action rt-toolbar-mode'),
      h20(RT.components.HeaderMore, {
        lang: props.lang,
        actions: secondary,
      }),
    ),
    h20('div', { className: 'rt-banner ' + (mode === 'default' ? 'default' : 'safe') },
      h20(RT.Icon, { name: mode === 'default' ? 'bolt' : 'shield' }),
      t20(props.lang, mode === 'default' ? 'mode.bannerDefault' : 'mode.bannerSafe'),
    ),
  )
}

/* --------------------------------- phases --------------------------------- */

RT.components.PhaseStepper = function (props) {
  var s = props.snapshot || {}
  var lang = props.lang
  var phases = Array.isArray(s.phases) ? s.phases.slice() : []
  var runs = Array.isArray(s.toolRuns) ? s.toolRuns : []
  var findings = Array.isArray(s.findings)
    ? s.findings
    : (Array.isArray(s.nodes) ? s.nodes : []).filter(function (node) { return node && node.type === 'finding' })
  var coverage = s.coverage || {}
  var assets = Array.isArray(s.assets) ? s.assets : []
  var evidenceCount = Number(s.evidence && s.evidence.count) || 0
  var nextPhase = s.nextPhase || null
  // The reason modal is shared by the skip and block controls. Both statuses
  // are limitations in the final report, so the Host requires a reason.
  var reasonHook = RT.React.useState(null)
  var reason = reasonHook[0]
  var setReason = reasonHook[1]
  var noteHook = RT.React.useState('')
  var note = noteHook[0]
  var setNote = noteHook[1]
  var errorHook = RT.React.useState('')
  var error = errorHook[0]
  var setError = errorHook[1]
  var busyHook = RT.React.useState(false)
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var completedHook = RT.React.useState(false)
  var showCompleted = completedHook[0]
  var setShowCompleted = completedHook[1]

  function openReason(phase, status) {
    setReason({ phaseId: phase.id, status: status })
    setNote('')
    setError('')
    setBusy(false)
  }

  function closeReason() {
    if (!busy) setReason(null)
  }

  function confirmReason() {
    if (!reason) return
    var text = String(note || '').trim()
    if (!text) {
      setError(t20(props.lang, 'phase.skipRequired'))
      return
    }
    setBusy(true)
    setError('')
    var request
    try {
      request = props.onSetPhase(reason.phaseId, reason.status, text)
    } catch (err) {
      request = Promise.reject(err)
    }
    Promise.resolve(request).then(function () {
      setBusy(false)
      setReason(null)
    }).catch(function (err) {
      // Keep the modal open so the operator can correct the reason after a
      // Host validation error (for example, skipping ahead in the phase order).
      setBusy(false)
      setError(String(err && err.message ? err.message : err))
    })
  }

  phases.sort(function (a, b) {
    var left = Number(a && a.order)
    var right = Number(b && b.order)
    if (!isFinite(left)) left = 99
    if (!isFinite(right)) right = 99
    return left - right
  })

  var groups = { active: [], blocked: [], pending: [], completed: [] }
  var closedCount = 0
  var skippedCount = 0
  phases.forEach(function (phase) {
    if (!phase || !phase.id) return
    var status = phase.status || 'pending'
    if (status === 'done') { closedCount += 1; groups.completed.push(phase); return }
    if (status === 'skipped') { closedCount += 1; skippedCount += 1; groups.completed.push(phase); return }
    if (status === 'running') { groups.active.push(phase); return }
    if (status === 'blocked') { groups.blocked.push(phase); return }
    groups.pending.push(phase)
  })
  var total = phases.length
  var percent = total ? Math.round((closedCount / total) * 100) : 0

  function countRuns(phaseId) {
    var count = 0
    runs.forEach(function (run) { if (run && run.phase === phaseId) count += 1 })
    return count
  }

  function countFindings(phaseId) {
    var count = 0
    findings.forEach(function (item) { if (item && item.phase === phaseId) count += 1 })
    return count
  }

  function durationOf(phase) {
    if (phase.status === 'running' && phase.startedAt) return RT.fmt.duration(Date.now() - Date.parse(phase.startedAt))
    if (phase.endedAt && phase.startedAt) return RT.fmt.duration(Date.parse(phase.endedAt) - Date.parse(phase.startedAt))
    return ''
  }

  function iconFor(status) {
    if (status === 'done') return 'check'
    if (status === 'running') return 'play'
    if (status === 'blocked') return 'x'
    if (status === 'skipped') return 'chevron'
    return 'dot'
  }

  function reasonOf(phase) {
    var text = String(phase.note || phase.reason || '').trim()
    return text
  }

  function phaseRow(phase) {
    var status = phase.status || 'pending'
    var isActive = status === 'running'
    var tools = countRuns(phase.id)
    var found = countFindings(phase.id)
    var duration = durationOf(phase)
    var meta = [t20(lang, 'phase.status.' + status)]
    // The active card renders duration/tools/findings as dedicated rows and
    // chips below, so its one-line meta stays short enough for the rail.
    if (!isActive && duration) meta.push(duration)
    var label = t20(lang, 'phase.' + phase.id) + ' — ' + t20(lang, 'phase.status.' + status)
    var body = h20('span', { className: 'rt-phase-body' },
      h20('span', { className: 'rt-phase-line' },
        h20('span', { className: 'rt-phase-icon', 'data-status': status }, isActive ? h20(RT.Icon, { name: iconFor(status), size: 12 }) : null),
        h20('span', { className: 'rt-phase-name' }, t20(lang, 'phase.' + phase.id)),
        found ? h20('span', { className: 'rt-phase-count', title: t20(lang, 'phase.findingsShort', { n: found }) }, String(found)) : null,
      ),
      h20('span', { className: 'rt-phase-meta' }, meta.join(' · ')),
    )
    return h20('div', { key: phase.id, className: 'rt-phase-entry' },
      h20('button', {
        type: 'button',
        className: 'rt-phase',
        'data-status': status,
        'data-current': isActive ? 'true' : undefined,
        'aria-pressed': props.filter === phase.id,
        'aria-current': isActive ? 'step' : undefined,
        'aria-label': label,
        onClick: function () { props.onFilter(props.filter === phase.id ? null : phase.id) },
        title: label,
      }, body),
      (status === 'blocked' || status === 'skipped') && reasonOf(phase)
        ? h20('div', { className: 'rt-phase-reason', 'data-status': status, title: reasonOf(phase) },
          h20(RT.Icon, { name: status === 'blocked' ? 'x' : 'chevron', size: 11 }),
          h20('span', null, reasonOf(phase)))
        : null,
      isActive ? h20('div', { className: 'rt-phase-detail' },
        h20('div', { className: 'rt-phase-detail-meta' },
          phase.startedAt ? h20('span', { title: t20(lang, 'phase.startedAt') }, t20(lang, 'phase.startedAt') + ' ' + RT.fmt.time(phase.startedAt)) : null,
          duration ? h20('span', null, t20(lang, 'phase.duration') + ' ' + duration) : null,
        ),
        h20('div', { className: 'rt-phase-chips' },
          h20('span', { className: 'rt-chip sm', title: t20(lang, 'phase.tools') }, t20(lang, 'phase.toolsShort', { n: tools })),
          h20('span', { className: 'rt-chip sm', title: t20(lang, 'findings.title') }, t20(lang, 'phase.findingsShort', { n: found })),
          h20('span', { className: 'rt-chip sm', title: t20(lang, 'phase.coverage') }, t20(lang, 'phase.coverageShort', { n: Math.round(Number(coverage.percent) || 0) })),
        ),
        h20('div', { className: 'rt-phase-actions' },
          h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { props.onSetPhase(phase.id, 'done') }, title: t20(lang, 'phase.setDone'), ariaLabel: t20(lang, 'phase.setDone') }, h20(RT.Icon, { name: 'check' }), t20(lang, 'phase.setDone')),
          h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { openReason(phase, 'skipped') }, title: t20(lang, 'phase.skip'), ariaLabel: t20(lang, 'phase.skip') }, h20(RT.Icon, { name: 'chevron' }), t20(lang, 'phase.skip')),
          h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { openReason(phase, 'blocked') }, title: t20(lang, 'phase.block'), ariaLabel: t20(lang, 'phase.block') }, h20(RT.Icon, { name: 'x' }), t20(lang, 'phase.block')),
        ),
      ) : null,
    )
  }

  function groupHead(key, icon, count, open, onToggle) {
    var label = t20(lang, 'phase.group.' + key)
    return h20('button', {
      type: 'button',
      className: 'rt-phase-group-head',
      'data-group': key,
      'data-open': open ? 'true' : 'false',
      'aria-expanded': onToggle ? open : undefined,
      'aria-label': label + ' · ' + count,
      onClick: onToggle || undefined,
    },
      h20('span', { className: 'rt-phase-group-icon', 'data-status': key }, h20(RT.Icon, { name: icon, size: 11 })),
      h20('span', { className: 'rt-phase-group-label' }, label),
      h20('span', { className: 'rt-phase-group-count' }, String(count)),
      onToggle ? h20('span', { className: 'rt-phase-caret' }, h20(RT.Icon, { name: 'chevron', size: 11 })) : null,
    )
  }

  var doneNames = groups.completed.map(function (phase) {
    return t20(lang, 'phase.' + phase.id) + (phase.status === 'skipped' ? ' (' + t20(lang, 'phase.status.skipped') + ')' : '')
  })

  return h20('aside', { className: 'rt-phasebar', 'aria-label': t20(lang, 'phase.title') },
    h20('div', { className: 'rt-phasebar-head' },
      h20('span', { className: 'rt-phasebar-title' }, t20(lang, 'phase.title')),
      h20('span', { className: 'rt-phasebar-count', title: t20(lang, 'phase.progressLabel') }, closedCount + '/' + (total || 9)),
      h20('span', { className: 'rt-spacer' }),
      props.filter ? h20('button', {
        type: 'button',
        className: 'rt-btn sm ghost',
        onClick: function () { props.onFilter(null) },
        title: t20(lang, 'phase.clearFilter'),
        'aria-label': t20(lang, 'phase.clearFilter'),
      }, h20(RT.Icon, { name: 'x' })) : null,
    ),
    h20('div', { className: 'rt-phase-progress' },
      typeof RT.Progress === 'function'
        ? h20(RT.Progress, { value: percent, title: t20(lang, 'phase.progressLabel') + ' ' + closedCount + '/' + (total || 9) })
        : h20('div', { className: 'rt-progress', role: 'progressbar', 'aria-valuenow': percent, title: t20(lang, 'phase.progressLabel') },
          h20('span', { style: { width: percent + '%' } })),
      h20('div', { className: 'rt-phase-progress-text' },
        h20('span', null, t20(lang, 'phase.progress', { done: closedCount, total: total || 9 })),
        skippedCount ? h20('span', { className: 'rt-phase-progress-skip' }, t20(lang, 'phase.skippedCount', { n: skippedCount })) : null,
      ),
    ),
    h20('div', { className: 'rt-phases' },
      groups.active.length
        ? h20('div', { className: 'rt-phase-group', 'data-group': 'active' },
          groupHead('active', 'play', groups.active.length, true, null),
          groups.active.map(phaseRow),
        )
        : null,
      groups.blocked.length
        ? h20('div', { className: 'rt-phase-group', 'data-group': 'blocked' },
          groupHead('blocked', 'x', groups.blocked.length, true, null),
          groups.blocked.map(phaseRow),
        )
        : null,
      groups.pending.length
        ? h20('div', { className: 'rt-phase-group', 'data-group': 'pending' },
          groupHead('pending', 'dot', groups.pending.length, true, null),
          groups.pending.map(phaseRow),
        )
        : null,
      groups.completed.length
        ? h20('div', { className: 'rt-phase-group', 'data-group': 'completed' },
          groupHead('completed', 'check', groups.completed.length, showCompleted, function () { setShowCompleted(!showCompleted) }),
          showCompleted
            ? groups.completed.map(phaseRow)
            : h20('div', { className: 'rt-phase-summary', title: doneNames.join(', ') },
              t20(lang, 'phase.completedSummary', { done: groups.completed.length, skipped: skippedCount }),
            ),
        )
        : null,
      !phases.length ? h20('div', { className: 'rt-phase-empty' }, t20(lang, 'phase.empty')) : null,
    ),
    h20('div', { className: 'rt-phase-next', 'data-rt-phase': 'next' },
      h20('span', { className: 'rt-phase-next-label' }, t20(lang, 'phase.nextAction')),
      h20('strong', { className: 'rt-phase-next-name' },
        nextPhase && nextPhase.id ? t20(lang, 'phase.' + nextPhase.id) : (phases.every(function (phase) { return phase.status === 'done' || phase.status === 'skipped' }) ? t20(lang, 'phase.nextNone') : (String(lang || '').toLowerCase().startsWith('ru') ? 'Выберите открытую фазу' : 'Select an open phase'))),
      nextPhase && nextPhase.reason
        ? h20('span', { className: 'rt-phase-next-reason', title: nextPhase.reason }, nextPhase.reason)
        : null,
      h20('div', { className: 'rt-phase-footer-chips' },
        h20('span', { className: 'rt-chip sm', title: t20(lang, 'evidence.title') }, evidenceCount + ' ' + t20(lang, 'phase.evidenceShort')),
        h20('span', { className: 'rt-chip sm', title: t20(lang, 'assets.title') }, assets.length + ' ' + t20(lang, 'phase.assetsShort')),
      ),
    ),
    reason ? h20(RT.Modal, {
      title: t20(props.lang, 'phase.skipTitle'),
      onClose: busy ? null : closeReason,
      footer: [
        h20(RT.Btn, { key: 'cancel', size: 'sm', variant: 'ghost', onClick: closeReason, disabled: busy }, t20(props.lang, 'common.cancel')),
        h20(RT.Btn, {
          key: 'confirm',
          size: 'sm',
          variant: reason.status === 'blocked' ? 'danger' : 'primary',
          disabled: busy || !String(note || '').trim(),
          onClick: confirmReason,
          title: t20(props.lang, 'phase.skipConfirm'),
        }, busy ? t20(props.lang, 'phase.skipSaving') : t20(props.lang, 'phase.skipConfirm')),
      ],
    },
      h20('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(props.lang, 'phase.skipHint')),
      h20(RT.Field, { label: t20(props.lang, 'phase.skipReason') },
        h20(RT.Textarea, {
          value: note,
          placeholder: t20(props.lang, 'phase.skipPlaceholder'),
          'aria-label': t20(props.lang, 'phase.skipReason'),
          onChange: function (event) { setNote(event.target.value) },
        }),
      ),
      error ? h20('div', { className: 'rt-banner error', role: 'alert' }, error) : null,
    ) : null,
  )
}

/* -------------------------------- activity -------------------------------- */

RT.components.Activity = function (props) {
  var s = props.snapshot || {}
  var lang = props.lang
  var phaseFilter = props.phaseFilter
  var toolFilter = props.toolFilter || ''
  var workerFilter = props.workerFilter || ''
  var stateHook = RT.React.useState('all')
  var stateFilter = stateHook[0]
  var setStateFilter = stateHook[1]
  var groupHook = RT.React.useState('phase')
  var groupBy = groupHook[0]
  var setGroupBy = groupHook[1]
  var collapsedHook = RT.React.useState(null)
  var collapsedOverride = collapsedHook[0]
  var setCollapsed = collapsedHook[1]
  var allItems = rtActivityItems(s, lang)
  var baseItems = allItems.filter(function (item) {
    if (phaseFilter && item.phase !== phaseFilter) return false
    if (toolFilter && item.tool !== toolFilter) return false
    if (workerFilter && item.workerId !== workerFilter) return false
    return true
  })
  var counts = { planned: 0, running: 0, completed: 0, failed: 0 }
  baseItems.forEach(function (item) { counts[rtActivityGroupKey(item)] = (counts[rtActivityGroupKey(item)] || 0) + 1 })
  var visible = stateFilter === 'all'
    ? baseItems
    : baseItems.filter(function (item) { return rtActivityGroupKey(item) === stateFilter })
  var grouped = { planned: [], running: [], completed: [], failed: [] }
  visible.forEach(function (item) {
    var key = rtActivityGroupKey(item)
    if (!grouped[key]) grouped[key] = []
    grouped[key].push(item)
  })
  var tools = []
  var workers = []
  allItems.forEach(function (item) {
    if (item.tool && tools.indexOf(item.tool) < 0) tools.push(item.tool)
    if (item.workerId && workers.indexOf(item.workerId) < 0) workers.push(item.workerId)
  })
  var filtersActive = Boolean(phaseFilter || toolFilter || workerFilter || stateFilter !== 'all')
  var collapsed = collapsedOverride || rtActivityDefaultCollapsed(baseItems, counts)

  function toggleGroup(key) {
    var next = Object.assign({}, collapsed)
    next[key] = !next[key]
    setCollapsed(next)
  }

  function clearFilters() {
    if (typeof props.onPhaseFilter === 'function') props.onPhaseFilter(null)
    if (typeof props.onToolFilter === 'function') props.onToolFilter('')
    if (typeof props.onWorkerFilter === 'function') props.onWorkerFilter('')
    setStateFilter('all')
  }

  function subgroupLabel(key) {
    if (!key) return t20(lang, 'common.unknown')
    if (groupBy === 'phase') return t20(lang, 'phase.' + key)
    if (groupBy === 'worker') return key === 'root' ? t20(lang, 'activity.groupBy.worker') + ' · root' : RT.fmt.shortId(key)
    return key
  }

  function renderRow(item) {
    if (item.planned) {
      return h20(RT.components.ActivityPlannedRow, { key: item.id, run: item, lang: lang })
    }
    return h20(RT.components.ActivityRow, {
      key: item.id, run: item, s: s, lang: lang,
      onKill: props.onKill, onSelectNode: props.onSelectNode,
    })
  }

  function renderGroup(state) {
    var list = grouped[state] || []
    if (!list.length) return null
    var isCollapsed = Boolean(collapsed[state])
    var bodyId = 'rt-activity-group-' + state
    var sub = {}
    var order = []
    list.forEach(function (item) {
      var key = rtActivitySubkey(item, groupBy)
      if (!Object.prototype.hasOwnProperty.call(sub, key)) { sub[key] = []; order.push(key) }
      sub[key].push(item)
    })
    var head = h20('button', {
      type: 'button',
      className: 'rt-activity-group-head',
      'aria-expanded': !isCollapsed,
      'aria-controls': bodyId,
      title: t20(lang, isCollapsed ? 'activity.expandGroup' : 'activity.collapseGroup'),
      onClick: function () { toggleGroup(state) },
    },
      h20('span', { className: 'rt-activity-state-dot ' + state }),
      h20('strong', null, t20(lang, 'activity.group.' + state)),
      h20('span', { className: 'rt-activity-group-count' }, String(list.length)),
      h20('span', { className: 'rt-spacer' }),
      h20('span', { className: 'rt-dim', style: { fontSize: 11, transform: isCollapsed ? 'none' : 'rotate(90deg)' } },
        h20(RT.Icon, { name: 'chevron', size: 11 })),
    )
    /* A collapsed group still previews its newest row so the state group is not
       a blind box: the header count, the latest entry and an explicit way back
       into the full list stay reachable with a single Tab stop. */
    if (isCollapsed) {
      return h20('div', { key: state, className: 'rt-activity-group', 'data-state': state, 'data-collapsed': 'true' },
        head,
        h20('div', { className: 'rt-activity-preview', id: bodyId },
          list.slice(0, 1).map(renderRow),
          h20('div', { className: 'rt-activity-preview-note' }, t20(lang, 'activity.latestOnly')),
          h20('button', {
            type: 'button',
            className: 'rt-activity-showall',
            onClick: function () { toggleGroup(state) },
            title: t20(lang, 'activity.showAll', { n: list.length }),
          }, t20(lang, 'activity.showAll', { n: list.length }), h20(RT.Icon, { name: 'chevron', size: 11 })),
        ),
      )
    }
    return h20('div', { key: state, className: 'rt-activity-group', 'data-state': state },
      head,
      h20('div', { className: 'rt-activity-group-body', id: bodyId },
        groupBy === 'none'
          ? list.map(renderRow)
          : order.map(function (key) {
            return h20('div', { className: 'rt-activity-subgroup', key: key || 'none' },
              h20('div', { className: 'rt-activity-subgroup-title' },
                subgroupLabel(key),
                h20('span', { className: 'rt-activity-group-count' }, String(sub[key].length)),
              ),
              sub[key].map(renderRow),
            )
          }),
      ),
    )
  }

  var toolbar = h20('div', { className: 'rt-activity-toolbar', role: 'group', 'aria-label': t20(lang, 'activity.title') },
    h20('span', { className: 'rt-section-title', style: { margin: 0 } }, t20(lang, 'activity.title')),
    h20('span', { className: 'rt-chip', title: t20(lang, 'activity.count', { n: visible.length }) },
      t20(lang, 'activity.count', { n: visible.length })),
    h20('span', { className: 'rt-spacer' }),
    h20(RT.Select, {
      value: phaseFilter || '',
      onChange: function (event) { if (props.onPhaseFilter) props.onPhaseFilter(event.target.value || null) },
      'aria-label': t20(lang, 'activity.filter.phase'),
    }, h20('option', { value: '' }, t20(lang, 'activity.filter.phase') + ': ' + t20(lang, 'common.all')), (s.phases || []).map(function (phase) {
      return h20('option', { key: phase.id, value: phase.id }, t20(lang, 'phase.' + phase.id))
    })),
    h20(RT.Select, {
      value: toolFilter,
      onChange: function (event) { if (props.onToolFilter) props.onToolFilter(event.target.value) },
      'aria-label': t20(lang, 'activity.filter.tool'),
    }, h20('option', { value: '' }, t20(lang, 'activity.filter.tool') + ': ' + t20(lang, 'common.all')), tools.map(function (tool) {
      return h20('option', { key: tool, value: tool }, tool)
    })),
    h20(RT.Select, {
      value: workerFilter,
      onChange: function (event) { if (props.onWorkerFilter) props.onWorkerFilter(event.target.value) },
      'aria-label': t20(lang, 'activity.filter.worker'),
    }, h20('option', { value: '' }, t20(lang, 'activity.filter.worker') + ': ' + t20(lang, 'common.all')), workers.map(function (worker) {
      return h20('option', { key: worker, value: worker }, RT.fmt.shortId(worker))
    })),
    h20(RT.Select, {
      value: stateFilter,
      onChange: function (event) { setStateFilter(event.target.value) },
      'aria-label': t20(lang, 'activity.filter.state'),
      title: t20(lang, 'activity.groups'),
    },
      h20('option', { value: 'all' }, t20(lang, 'activity.filter.allStates') + ' (' + baseItems.length + ')'),
      RT_ACTIVITY_STATES.map(function (state) {
        return h20('option', { key: state, value: state }, t20(lang, 'activity.state.' + state) + ' (' + (counts[state] || 0) + ')')
      }),
    ),
    h20(RT.Select, {
      value: groupBy,
      onChange: function (event) { setGroupBy(event.target.value) },
      'aria-label': t20(lang, 'activity.groupBy'),
      title: t20(lang, 'activity.groupBy'),
    },
      h20('option', { value: 'none' }, t20(lang, 'activity.groupBy.none')),
      h20('option', { value: 'phase' }, t20(lang, 'activity.groupBy.phase')),
      h20('option', { value: 'target' }, t20(lang, 'activity.groupBy.target')),
      h20('option', { value: 'tool' }, t20(lang, 'activity.groupBy.tool')),
      h20('option', { value: 'worker' }, t20(lang, 'activity.groupBy.worker')),
    ),
    filtersActive ? h20(RT.Btn, {
      size: 'sm', variant: 'ghost', onClick: clearFilters, title: t20(lang, 'activity.clearFilters'),
    }, t20(lang, 'activity.clearFilters')) : null,
  )

  var countsLine = h20('div', {
    className: 'rt-dim',
    style: { padding: '6px 10px 0', fontSize: 11.5 },
    'aria-live': 'polite',
  }, t20(lang, 'activity.counts', {
    planned: counts.planned || 0,
    running: counts.running || 0,
    completed: counts.completed || 0,
    failed: counts.failed || 0,
  }))

  if (allItems.length === 0) {
    return h20('div', null, toolbar, h20(RT.Empty, {
      title: t20(lang, 'activity.empty'),
      icon: 'list',
      hint: t20(lang, 'activity.emptyHint'),
    }))
  }

  if (visible.length === 0) {
    return h20('div', null, toolbar, countsLine, h20(RT.Empty, {
      title: t20(lang, 'activity.noItems'),
      icon: 'list',
      hint: t20(lang, 'activity.emptyHint'),
      action: filtersActive ? { label: t20(lang, 'activity.clearFilters'), onClick: clearFilters } : null,
    }))
  }

  return h20('div', { className: 'rt-col', style: { gap: 0 } },
    toolbar,
    countsLine,
    h20('div', { className: 'rt-activity-groups' },
      counts.planned > 0
        ? h20('div', { className: 'rt-dim', style: { fontSize: 11.5 } },
          t20(lang, collapsed.planned ? 'activity.plannedCollapsed' : 'activity.plannedHint'))
        : null,
      RT_ACTIVITY_STATES.map(renderGroup),
    ),
  )
}

RT.components.ActivityPlannedRow = function (props) {
  var lang = props.lang
  var run = props.run
  return h20('div', { className: 'rt-activity-row rt-activity-planned', 'data-state': 'planned' },
    h20('div', { className: 'rt-row', style: { alignItems: 'baseline' } },
      h20('span', { className: 'rt-mono', style: { fontWeight: 600 } }, run.tool),
      run.phase ? h20('span', { className: 'rt-chip' }, t20(lang, 'phase.' + run.phase)) : null,
      run.workerId && run.workerId !== 'root' ? h20('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, RT.fmt.shortId(run.workerId)) : null,
      h20('span', { className: 'rt-spacer' }),
      h20('span', { className: 'rt-chip', title: t20(lang, 'activity.source') }, run.sourceLabel),
      h20('span', { className: 'rt-warn', style: { fontSize: 11.5 } }, rtRunStateLabel(lang, 'planned')),
    ),
    run.command ? h20('div', { className: 'rt-dim', style: { marginTop: 3, fontSize: 11.5, overflowWrap: 'anywhere' } }, run.command) : null,
    run.target ? h20('div', { className: 'rt-mono rt-dim', style: { marginTop: 2, fontSize: 11.5 } }, '→ ' + run.target) : null,
  )
}

RT.components.ActivityRow = function (props) {
  var run = props.run
  var lang = props.lang
  var hook = RT.React.useState(false)
  var open = hook[0]
  var setOpen = hook[1]
  var state = run.state || rtRunState(run)
  var statusTone = state === 'failed' ? 'rt-err' : state === 'running' ? 'rt-warn' : state === 'completed' ? 'rt-ok' : 'rt-dim'
  return h20('div', { className: 'rt-activity-row', 'data-state': state },
    h20('div', { className: 'rt-row', style: { alignItems: 'baseline' } },
      h20('span', { className: 'rt-mono', style: { fontWeight: 600 } }, run.tool),
      h20('span', { className: 'rt-chip' }, t20(lang, 'phase.' + run.phase)),
      run.workerId && run.workerId !== 'root' ? h20('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, RT.fmt.shortId(run.workerId)) : null,
      h20('span', { className: 'rt-spacer' }),
      run.status === 'running' ? h20(RT.Btn, { size: 'sm', variant: 'danger', onClick: function () { props.onKill(run) }, title: t20(lang, 'activity.kill') }, h20(RT.Icon, { name: 'stop' })) : null,
      h20('span', { className: statusTone, style: { fontSize: 11.5 } }, rtRunStatusLabel(lang, run.status)),
      run.exitCode !== null && run.exitCode !== undefined ? h20('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(lang, 'activity.exit') + ' ' + run.exitCode) : null,
      run.durationMs ? h20('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, RT.fmt.duration(run.durationMs)) : null,
    ),
    h20('div', { className: 'rt-mono', style: { marginTop: 3, wordBreak: 'break-word' } },
      run.command,
      run.target ? h20('span', { className: 'rt-dim' }, '  → ' + run.target) : null,
    ),
    run.runtime || run.truncated ? h20('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 2 } },
      run.runtime ? t20(lang, 'activity.runtime') + ': ' + run.runtime : '',
      run.truncated ? (run.runtime ? ' · ' : '') + t20(lang, 'activity.truncated') : '',
    ) : null,
    h20('div', { style: { marginTop: 4 } },
      h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setOpen(!open) } },
        open ? t20(lang, 'activity.collapse') : t20(lang, 'activity.expand'),
      ),
    ),
    open ? h20('div', { style: { marginTop: 5, display: 'flex', flexDirection: 'column', gap: 4 } },
      h20('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(lang, 'activity.stdout')),
      h20('pre', { className: 'rt-code' }, run.stdout || '—'),
      run.stderr ? h20('div', null,
        h20('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(lang, 'activity.stderr')),
        h20('pre', { className: 'rt-code', style: { color: 'var(--dsw-alias-state-error-primary,#e5484d)' } }, run.stderr),
      ) : null,
    ) : null,
  )
}

/* -------------------------------- findings -------------------------------- */

RT.components.Findings = function (props) {
  var s = props.snapshot || {}
  var lang = props.lang
  var filterHook = RT.React.useState('all')
  var filter = filterHook[0]
  var setFilter = filterHook[1]
  var verificationHook = RT.React.useState('all')
  var verificationFilter = verificationHook[0]
  var setVerificationFilter = verificationHook[1]
  var exploitabilityHook = RT.React.useState('all')
  var exploitabilityFilter = exploitabilityHook[0]
  var setExploitabilityFilter = exploitabilityHook[1]
  var exploitationHook = RT.React.useState('all')
  var exploitationFilter = exploitationHook[0]
  var setExploitationFilter = exploitationHook[1]
  var findings = (s.findings || []).slice()
  var order = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }
  findings.sort(function (a, b) { return (order[b.severity] || 0) - (order[a.severity] || 0) })
  var items = findings.map(function (node) { return { node: node, dims: rtFindingDims(node) } })
  var counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  var dimCounts = {
    verification: { verified: 0, unverified: 0 },
    exploitability: { exploitable: 0, 'not-exploitable': 0, unknown: 0 },
    exploitation: { exploited: 0, 'not-exploited': 0, attempted: 0, 'not-attempted': 0 },
  }
  items.forEach(function (item) {
    var severity = RT.fmt.severity(item.node)
    counts[severity] = (counts[severity] || 0) + 1
    dimCounts.verification[item.dims.verification] = (dimCounts.verification[item.dims.verification] || 0) + 1
    dimCounts.exploitability[item.dims.exploitability] = (dimCounts.exploitability[item.dims.exploitability] || 0) + 1
    dimCounts.exploitation[item.dims.exploitation] = (dimCounts.exploitation[item.dims.exploitation] || 0) + 1
  })
  var filtersActive = Boolean(filter !== 'all' || verificationFilter !== 'all' || exploitabilityFilter !== 'all' || exploitationFilter !== 'all')
  var visible = items.filter(function (item) {
    if (filter !== 'all' && RT.fmt.severity(item.node) !== filter) return false
    if (verificationFilter !== 'all' && item.dims.verification !== verificationFilter) return false
    if (exploitabilityFilter !== 'all' && item.dims.exploitability !== exploitabilityFilter) return false
    if (exploitationFilter !== 'all' && item.dims.exploitation !== exploitationFilter) return false
    return true
  })
  var summary = ['critical', 'high', 'medium', 'low', 'info'].filter(function (severity) {
    return counts[severity] > 0
  }).map(function (severity) {
    return h20('span', {
      key: severity,
      className: 'rt-chip rt-sev-count',
      title: t20(lang, 'severity.' + severity) + ': ' + counts[severity],
    },
      h20('span', { className: 'rt-dot', style: { background: RT.severityVar(severity) } }),
      String(counts[severity]),
      h20('span', { className: 'rt-dim' }, t20(lang, 'severity.' + severity)),
    )
  })

  function resetFilters() {
    setFilter('all')
    setVerificationFilter('all')
    setExploitabilityFilter('all')
    setExploitationFilter('all')
  }

  function dimensionSelect(dimension, value, onChange) {
    return h20(RT.Select, {
      value: value,
      onChange: function (event) { onChange(event.target.value) },
      'aria-label': t20(lang, 'findings.filter.' + dimension),
      title: t20(lang, 'findings.' + dimension),
    },
      h20('option', { value: 'all' }, t20(lang, 'findings.filter.' + dimension) + ': ' + t20(lang, 'findings.filter.all') + ' (' + items.length + ')'),
      rtDimensionValues(dimension).map(function (option) {
        return h20('option', { key: option, value: option },
          t20(lang, 'findings.' + dimension + '.' + option) + ' (' + (dimCounts[dimension][option] || 0) + ')')
      }),
    )
  }

  var head = h20('div', { className: 'rt-section', style: { display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' } },
    h20('h2', { className: 'rt-section-title', style: { margin: 0 } }, t20(lang, 'findings.title')),
    h20('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(lang, 'findings.count', { n: findings.length })),
    h20('span', { className: 'rt-spacer' }),
    h20('div', { className: 'rt-finding-filters', role: 'group', 'aria-label': t20(lang, 'findings.dimensions') },
      h20(RT.Select, {
        value: filter,
        onChange: function (event) { setFilter(event.target.value) },
        'aria-label': t20(lang, 'findings.filter'),
      },
        h20('option', { value: 'all' }, t20(lang, 'findings.filter') + ': ' + t20(lang, 'findings.filter.all')),
        ['critical', 'high', 'medium', 'low', 'info'].map(function (sev) {
          return h20('option', { key: sev, value: sev }, t20(lang, 'severity.' + sev) + ' (' + (counts[sev] || 0) + ')')
        }),
      ),
      dimensionSelect('verification', verificationFilter, setVerificationFilter),
      dimensionSelect('exploitability', exploitabilityFilter, setExploitabilityFilter),
      dimensionSelect('exploitation', exploitationFilter, setExploitationFilter),
      filtersActive ? h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: resetFilters, title: t20(lang, 'findings.filter.reset') }, t20(lang, 'findings.filter.reset')) : null,
    ),
    summary.length > 0 ? h20('div', { className: 'rt-row rt-sev-summary', style: { flexBasis: '100%', gap: 5 } }, summary) : null,
  )

  var legend = h20('details', { className: 'rt-legend' },
    h20('summary', null, t20(lang, 'findings.legend')),
    h20('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 4 } }, t20(lang, 'findings.legendHint')),
    h20('div', { className: 'rt-legend-grid' },
      ['verification', 'exploitability', 'exploitation'].map(function (dimension) {
        return h20('div', { className: 'rt-legend-col', key: dimension },
          h20('b', null, t20(lang, 'findings.' + dimension)),
          rtDimensionValues(dimension).map(function (value) {
            return h20('div', { className: 'rt-legend-row', key: value },
              rtDimensionBadge(lang, dimension, value),
              h20('span', null, t20(lang, 'findings.legend.' + dimension + '.' + value)),
            )
          }),
        )
      }),
    ),
  )

  if (findings.length === 0) {
    return h20('div', null, head, legend, h20(RT.Empty, {
      title: t20(lang, 'findings.empty'),
      icon: 'list',
      hint: t20(lang, 'findings.emptyHint'),
      action: props.onScope ? { label: t20(lang, 'status.settings'), onClick: props.onScope } : null,
    }))
  }

  if (visible.length === 0) {
    return h20('div', null, head, legend, h20(RT.Empty, {
      title: t20(lang, 'findings.empty'),
      icon: 'list',
      hint: t20(lang, 'findings.filter.empty'),
      action: { label: t20(lang, 'findings.filter.reset'), onClick: resetFilters },
    }))
  }

  return h20('div', null, head, legend, h20('div', { className: 'rt-list', style: { padding: 10 } }, visible.map(function (item) {
    var node = item.node
    var severity = RT.fmt.severity(node)
    var meta = [
      node.asset || t20(lang, 'common.unknown'),
      t20(lang, 'phase.' + node.phase),
    ].join(' · ')
    function open() { props.onOpen(node) }
    return h20('div', {
      key: node.id,
      className: 'rt-item click rt-finding-card',
      role: 'button',
      tabIndex: 0,
      'aria-label': node.title,
      onClick: open,
      onKeyDown: function (event) {
        if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); open() }
      },
    },
      h20('div', { className: 'rt-row', style: { alignItems: 'baseline' } },
        h20(RT.Sev, { severity: severity, score: node.cvss }),
        h20('strong', { style: { fontSize: 12.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: '1 1 auto' } }, node.title),
      ),
      h20('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 3, wordBreak: 'break-word' } }, meta),
      h20('div', { className: 'rt-finding-dims', 'aria-label': t20(lang, 'findings.dimensions') },
        rtDimensionBadge(lang, 'verification', item.dims.verification),
        rtDimensionBadge(lang, 'exploitability', item.dims.exploitability),
        rtDimensionBadge(lang, 'exploitation', item.dims.exploitation),
      ),
      h20('div', { className: 'rt-row', style: { marginTop: 5, gap: 4, flexWrap: 'wrap' } },
        node.cwe ? h20('span', { className: 'rt-chip' }, node.cwe) : null,
        node.owasp ? h20('span', { className: 'rt-chip' }, node.owasp) : null,
        node.wstg && node.wstg.length ? h20('span', { className: 'rt-chip' }, node.wstg.join(', ')) : null,
        h20('span', { className: 'rt-spacer' }),
        h20(RT.Btn, {
          size: 'sm',
          variant: node.status === 'reported' ? 'ghost' : 'default',
          disabled: node.status === 'reported',
          onClick: function (event) { event.stopPropagation(); props.onPromote(node) },
        }, node.status === 'reported' ? t20(lang, 'findings.promoted') : t20(lang, 'findings.promote')),
      ),
    )
  })))
}

RT.components.FindingModal = function (props) {
  var node = props.node
  var lang = props.lang
  var severity = RT.fmt.severity(node)
  var dims = rtFindingDims(node)
  return h20(RT.Modal, {
    title: t20(lang, 'findings.title'),
    onClose: props.onClose,
    footer: [
      h20(RT.Btn, { key: 'verify', size: 'sm', onClick: function () { props.onVerify(node) } }, t20(lang, 'findings.verify')),
      h20(RT.Btn, { key: 'promote', size: 'sm', variant: 'primary', onClick: function () { props.onPromote(node) } }, t20(lang, 'findings.promote')),
      h20(RT.Btn, { key: 'close', size: 'sm', variant: 'ghost', onClick: props.onClose }, t20(lang, 'common.close')),
    ],
  },
    h20('div', { className: 'rt-row' }, h20(RT.Sev, { severity: severity, score: node.cvss }), h20('strong', null, node.title)),
    h20('div', { className: 'rt-finding-dims', 'aria-label': t20(lang, 'findings.dimensions') },
      rtDimensionBadge(lang, 'verification', dims.verification),
      rtDimensionBadge(lang, 'exploitability', dims.exploitability),
      rtDimensionBadge(lang, 'exploitation', dims.exploitation),
    ),
    h20(RT.KV, { rows: [
      [t20(lang, 'findings.asset'), node.asset],
      [t20(lang, 'findings.phase'), t20(lang, 'phase.' + node.phase)],
      [t20(lang, 'findings.verification'), t20(lang, 'findings.verification.' + dims.verification)],
      [t20(lang, 'findings.exploitability'), t20(lang, 'findings.exploitability.' + dims.exploitability)],
      [t20(lang, 'findings.exploitation'), t20(lang, 'findings.exploitation.' + dims.exploitation)],
      [t20(lang, 'findings.status'), t20(lang, 'findings.status.' + node.status)],
      [t20(lang, 'findings.cvss'), node.cvss !== undefined ? String(node.cvss) : undefined],
      [t20(lang, 'findings.vector'), node.cvssVector],
      [t20(lang, 'findings.cwe'), node.cwe],
      [t20(lang, 'findings.owasp'), node.owasp],
      ['WSTG', node.wstg && node.wstg.length ? node.wstg.join(', ') : undefined],
      [t20(lang, 'inspector.created'), RT.fmt.time(node.createdAt)],
    ] }),
    node.detail ? h20('div', null, h20('h3', { className: 'rt-section-title' }, t20(lang, 'findings.detail')), h20('div', null, node.detail)) : null,
    node.evidence ? h20('div', null, h20('h3', { className: 'rt-section-title' }, t20(lang, 'findings.evidence')), h20('pre', { className: 'rt-code' }, node.evidence)) : null,
    node.remediation ? h20('div', null, h20('h3', { className: 'rt-section-title' }, t20(lang, 'findings.remediation')), h20('div', null, node.remediation)) : null,
  )
}

/* --------------------------------- assets --------------------------------- */

RT.components.Assets = function (props) {
  var s = props.snapshot || {}
  var lang = props.lang
  var assets = s.assets || []
  var kindHook = RT.React.useState('all')
  var kindFilter = kindHook[0]
  var setKindFilter = kindHook[1]
  var originHook = RT.React.useState('all')
  var originFilter = originHook[0]
  var setOriginFilter = originHook[1]
  var sortHook = RT.React.useState('newest')
  var sortBy = sortHook[0]
  var setSortBy = sortHook[1]
  var newHook = RT.React.useState({})
  var newIds = newHook[0]
  var setNewIds = newHook[1]
  var previousRef = RT.React.useRef(null)
  var topology = RT.components.Topology
    ? h20(RT.components.Topology, {
        snapshot: s,
        lang: lang,
        t: function (key, vars) { return t20(lang, key, vars) },
        onSelect: props.onSelect,
      })
    : null
  var detailHook = RT.React.useState(null)
  var detail = detailHook[0]
  var setDetail = detailHook[1]
  var copiedHook = RT.React.useState(false)
  var copied = copiedHook[0]
  var setCopied = copiedHook[1]

  // Track assets that appeared after the first snapshot so truly new
  // discoveries stand out without a reload; explicit meta flags win.
  RT.React.useEffect(function () {
    var ids = {}
    assets.forEach(function (node) { if (node && node.id) ids[node.id] = true })
    var previous = previousRef.current
    previousRef.current = ids
    if (!previous) return
    var fresh = Object.keys(ids).filter(function (id) { return !previous[id] })
    if (!fresh.length) return
    setNewIds(function (current) {
      var next = Object.assign({}, current)
      fresh.forEach(function (id) { next[id] = true })
      return next
    })
  }, [s.assets])

  function kindOf(node, meta) {
    var kind = String(meta.kind || meta.type || node.kind || '').toLowerCase()
    if (!kind || kind === 'asset') {
      var value = String(node.asset || node.title || '')
      if (value.indexOf('/') >= 0 && /^\d/.test(value)) kind = 'cidr'
      else if (value.indexOf('://') >= 0) kind = 'url'
      else kind = 'asset'
    }
    return kind
  }

  function sourceOf(node, meta) {
    var bits = []
    if (meta.factId) bits.push(t20(lang, 'assets.fact', { id: String(meta.factId) }))
    if (meta.evidenceId) bits.push(t20(lang, 'assets.evidence', { id: String(meta.evidenceId) }))
    if (meta.source && typeof meta.source === 'string') bits.push(String(meta.source))
    if (node.factId) bits.push(t20(lang, 'assets.fact', { id: String(node.factId) }))
    if (node.toolRunId) bits.push('run ' + RT.fmt.shortId(node.toolRunId))
    return bits.length ? bits.join(' · ') : t20(lang, 'assets.noSource')
  }

  function openDetail(entry) {
    if (!entry) return
    setCopied(false)
    setDetail(entry)
  }

  function linkedRecords(snapshot, entry) {
    var meta = entry.meta || {}
    var node = entry.node || {}
    function list(value) {
      if (Array.isArray(value)) return value
      if (value === undefined || value === null || value === '') return []
      return [value]
    }
    function unique(values) {
      var seen = {}
      return values.filter(function (value) {
        if (value === undefined || value === null || value === '') return false
        var key = String(value)
        if (seen[key]) return false
        seen[key] = true
        return true
      })
    }
    var nodes = Array.isArray(snapshot.nodes) ? snapshot.nodes : []
    var evidenceItems = Array.isArray(snapshot.evidence) ? snapshot.evidence : (snapshot.evidence && Array.isArray(snapshot.evidence.items) ? snapshot.evidence.items : [])
    function findNode(type, id) {
      for (var index = 0; index < nodes.length; index += 1) {
        if (nodes[index] && nodes[index].type === type && String(nodes[index].id) === String(id)) return nodes[index]
      }
      return null
    }
    function idsOf(item) {
      var itemMeta = item && item.meta && typeof item.meta === 'object' ? item.meta : {}
      return list(item && item.evidenceIds).concat(list(item && item.evidenceId), list(itemMeta.evidenceIds), list(itemMeta.evidenceId))
    }
    var factIds = list(meta.factIds).concat(list(meta.factId), list(node.factId))
    var factNodes = unique(factIds).map(function (id) { return findNode('fact', id) }).filter(Boolean)
    var assetValues = unique([node.asset, node.title, meta.target, meta.value, node.value].map(function (value) {
      return value === undefined || value === null ? '' : String(value)
    })).filter(Boolean)
    function naked(value) {
      return String(value || '').trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/\/:?\d+$/, '').replace(/\/.*$/, '').replace(/\.$/, '')
    }
    nodes.forEach(function (candidate) {
      if (!candidate || candidate.type !== 'fact') return
      if (factNodes.indexOf(candidate) >= 0) return
      var candidateValues = [candidate.asset, candidate.meta && candidate.meta.target]
      if (assetValues.some(function (value) { return candidateValues.some(function (other) { return other && (String(other) === value || naked(other) === naked(value)) }) })) factNodes.push(candidate)
    })
    /* Findings point at assets by value ("https://app.test:443"), not only by
       id, so the detail view also matches findings whose `asset` is this asset. */
    var findingIds = list(meta.findingIds).concat(list(meta.findingId), list(node.findingId))
    var findingNodes = unique(findingIds).map(function (id) { return findNode('finding', id) }).filter(Boolean)
    nodes.forEach(function (candidate) {
      if (!candidate || candidate.type !== 'finding') return
      if (findingNodes.indexOf(candidate) >= 0) return
      var candidateValues = [candidate.asset, candidate.title]
      if (candidate.meta && typeof candidate.meta === 'object') candidateValues.push(candidate.meta.asset, candidate.meta.target)
      var matches = assetValues.some(function (value) {
        return candidateValues.some(function (candidateValue) {
          return candidateValue !== undefined && candidateValue !== null && (String(candidateValue) === value || naked(candidateValue) === naked(value))
        })
      })
      if (matches) findingNodes.push(candidate)
    })
    var evidenceIds = list(meta.evidenceIds).concat(list(meta.evidenceId), list(node.evidenceId))
    evidenceItems.forEach(function (item) {
      if (!item || !item.id) return
      var target = item.target || (item.meta && item.meta.target)
      if (target && assetValues.some(function (value) { return String(target) === value || naked(target) === naked(value) })) evidenceIds.push(item.id)
    })
    factNodes.forEach(function (fact) { evidenceIds = evidenceIds.concat(idsOf(fact)) })
    findingNodes.forEach(function (finding) { evidenceIds = evidenceIds.concat(idsOf(finding)) })
    function describeEvidence(id) {
      var match = null
      for (var index = 0; index < evidenceItems.length; index += 1) {
        if (evidenceItems[index] && String(evidenceItems[index].id) === String(id)) { match = evidenceItems[index]; break }
      }
      return { id: String(id), title: match ? String(match.title || match.kind || id) : '', found: Boolean(match) }
    }
    function describe(type, item) {
      return { id: String(item.id), title: String(item.title || item.asset || item.id), found: true }
    }
    return {
      facts: factNodes.map(function (item) { return describe('fact', item) }),
      findings: findingNodes.map(function (item) { return describe('finding', item) }),
      evidence: unique(evidenceIds).map(describeEvidence),
    }
  }

  function field(label, value) {
    if (value === undefined || value === null || value === '') return null
    return h20('div', { className: 'rt-asset-field', key: 'f-' + label },
      h20('span', null, label),
      h20('span', null, String(value)),
    )
  }

  function linkList(label, rows) {
    if (!rows || rows.length === 0) return null
    return h20('div', { className: 'rt-asset-links' },
      h20('div', { className: 'rt-section-title', style: { margin: 0, fontSize: 11 } }, label),
      rows.map(function (row) {
        return h20('div', { className: 'rt-asset-link', key: label + '-' + row.id },
          h20(RT.Icon, { name: row.found ? 'check' : 'dot', size: 11 }),
          h20('span', { className: 'rt-mono', style: { fontSize: 11 } }, row.id),
          row.title ? h20('span', { className: 'rt-dim', style: { minWidth: 0, overflowWrap: 'anywhere' } }, row.title) : null,
        )
      }),
    )
  }

  function detailModal(entry) {
    if (!entry) return null
    var node = entry.node || {}
    var meta = entry.meta || {}
    var links = linkedRecords(s, entry)
    var hasLinks = links.facts.length + links.findings.length + links.evidence.length > 0
    var value = String(node.asset || node.title || '')
    var extraKeys = Object.keys(meta).filter(function (key) {
      return ['kind', 'type', 'origin', 'firstSeen', 'lastSeen', 'discoveredAt', 'isNew', 'new', 'service', 'port', 'technology', 'factId', 'factIds', 'evidenceId', 'evidenceIds', 'findingId', 'findingIds', 'source', 'target', 'detail', 'cidr'].indexOf(key) < 0
    })
    return h20(RT.Modal, {
      title: t20(lang, 'assets.detailTitle') + ' · ' + String(node.title || value || entry.kind),
      width: 520,
      onClose: function () { setDetail(null) },
    },
      h20('div', { className: 'rt-asset-detail' },
        h20('div', { className: 'rt-asset-value' },
          h20('span', null, value),
          h20(RT.Btn, {
            size: 'sm',
            variant: 'ghost',
            title: t20(lang, 'assets.copyValue'),
            ariaLabel: t20(lang, 'assets.copyValue'),
            onClick: function () {
              RT.copyText(value).then(function (ok) { if (ok) setCopied(true) })
            },
          }, h20(RT.Icon, { name: 'copy', size: 12 }), copied ? t20(lang, 'common.copied') : t20(lang, 'common.copy')),
        ),
        h20('div', { className: 'rt-asset-grid' },
          field(t20(lang, 'assets.kind'), entry.kind),
          field(t20(lang, 'assets.origin'), t20(lang, 'assets.origin.' + entry.origin)),
          field(t20(lang, 'assets.newBadge'), entry.isNew ? t20(lang, 'common.yes') : t20(lang, 'common.no')),
          field(t20(lang, 'assets.phase'), node.phase ? t20(lang, 'phase.' + node.phase) : ''),
          field(t20(lang, 'assets.firstSeen'), entry.firstSeen ? RT.fmt.time(entry.firstSeen) : ''),
          field(t20(lang, 'assets.lastSeen'), entry.lastSeen ? RT.fmt.time(entry.lastSeen) : ''),
          field(t20(lang, 'assets.source'), entry.source),
          field(t20(lang, 'assets.nodeId'), node.id),
          field(t20(lang, 'assets.target'), meta.target || node.target),
          field(t20(lang, 'team.owner'), node.owner),
          field('Service', meta.service),
          field('Port', meta.port),
          field('Technology', meta.technology),
        ),
        h20('div', { className: 'rt-section-title', style: { margin: 0 } }, t20(lang, 'assets.linked')),
        !hasLinks ? h20('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(lang, 'assets.noLinks')) : null,
        linkList(t20(lang, 'assets.linkedFacts'), links.facts),
        linkList(t20(lang, 'assets.linkedFindings'), links.findings),
        linkList(t20(lang, 'assets.linkedEvidence'), links.evidence),
        extraKeys.length > 0 ? h20('div', null,
          h20('div', { className: 'rt-section-title', style: { margin: 0 } }, t20(lang, 'assets.meta')),
          h20('pre', { className: 'rt-code', style: { maxHeight: 180, whiteSpace: 'pre-wrap', fontSize: 11 } },
            extraKeys.map(function (key) {
              var raw = meta[key]
              return key + ': ' + (raw && typeof raw === 'object' ? JSON.stringify(raw) : String(raw))
            }).join('\n')),
        ) : null,
        meta.detail ? h20('div', { className: 'rt-dim', style: { fontSize: 11.5, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' } }, String(meta.detail)) : null,
      ),
    )
  }

  var now = Date.now()
  var entries = assets.map(function (node) {
    var meta = node.meta && typeof node.meta === 'object' ? node.meta : {}
    var origin = meta.origin === 'scope' ? 'scope' : 'discovered'
    var firstSeen = meta.firstSeen || node.createdAt || meta.discoveredAt || ''
    var lastSeen = meta.lastSeen || firstSeen
    var firstMs = Date.parse(firstSeen)
    var recent = isFinite(firstMs) && (now - firstMs) >= 0 && (now - firstMs) < 30 * 60 * 1000
    var isNew = Boolean(newIds[node.id] || meta.isNew === true || meta.new === true || (origin === 'discovered' && recent))
    return {
      node: node,
      meta: meta,
      origin: origin,
      kind: kindOf(node, meta),
      firstSeen: firstSeen,
      lastSeen: lastSeen,
      source: sourceOf(node, meta),
      isNew: isNew,
      stamp: Date.parse(lastSeen || firstSeen || '') || 0,
    }
  })
  var counts = { total: entries.length, scope: 0, discovered: 0, new: 0 }
  var kindCounts = {}
  entries.forEach(function (entry) {
    counts[entry.origin] = (counts[entry.origin] || 0) + 1
    if (entry.isNew) counts.new += 1
    kindCounts[entry.kind] = (kindCounts[entry.kind] || 0) + 1
  })
  var kinds = Object.keys(kindCounts).sort()
  var filtered = entries.filter(function (entry) {
    if (originFilter !== 'all' && entry.origin !== originFilter) return false
    if (kindFilter !== 'all' && entry.kind !== kindFilter) return false
    return true
  })
  filtered.sort(function (a, b) {
    if (sortBy === 'name') return String(a.node.title || '').localeCompare(String(b.node.title || ''))
    if (sortBy === 'kind') {
      var byKind = a.kind.localeCompare(b.kind)
      return byKind || String(a.node.title || '').localeCompare(String(b.node.title || ''))
    }
    if (sortBy === 'oldest') return a.stamp - b.stamp
    return b.stamp - a.stamp
  })
  var filtersActive = originFilter !== 'all' || kindFilter !== 'all'

  function resetFilters() {
    setOriginFilter('all')
    setKindFilter('all')
  }

  var head = h20('div', {
    className: 'rt-section rt-asset-head',
    'data-rt-assets-head': 'true',
    style: { display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' },
  },
    h20('h2', { className: 'rt-section-title', style: { margin: 0 } }, t20(lang, 'assets.title')),
    h20('span', { className: 'rt-chip', 'aria-live': 'polite', title: t20(lang, 'assets.counts', counts) },
      t20(lang, 'assets.counts', counts)),
    h20('span', { className: 'rt-spacer' }),
    h20(RT.Select, {
      value: originFilter,
      onChange: function (event) { setOriginFilter(event.target.value) },
      'aria-label': t20(lang, 'assets.origin'),
      title: t20(lang, 'assets.origin'),
    },
      h20('option', { value: 'all' }, t20(lang, 'assets.origin.all')),
      h20('option', { value: 'scope' }, t20(lang, 'assets.origin.scope') + ' (' + counts.scope + ')'),
      h20('option', { value: 'discovered' }, t20(lang, 'assets.origin.discovered') + ' (' + counts.discovered + ')'),
    ),
    h20(RT.Select, {
      value: sortBy,
      onChange: function (event) { setSortBy(event.target.value) },
      'aria-label': t20(lang, 'assets.sort'),
      title: t20(lang, 'assets.sort'),
    },
      h20('option', { value: 'newest' }, t20(lang, 'assets.sort.newest')),
      h20('option', { value: 'oldest' }, t20(lang, 'assets.sort.oldest')),
      h20('option', { value: 'name' }, t20(lang, 'assets.sort.name')),
      h20('option', { value: 'kind' }, t20(lang, 'assets.sort.kind')),
    ),
    filtersActive ? h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: resetFilters, title: t20(lang, 'assets.reset') }, t20(lang, 'assets.reset')) : null,
    h20('div', { className: 'rt-asset-filters', role: 'group', 'aria-label': t20(lang, 'assets.kindFilter') },
      h20('button', {
        type: 'button',
        className: 'rt-kind-filter',
        'aria-pressed': kindFilter === 'all',
        onClick: function () { setKindFilter('all') },
      }, t20(lang, 'assets.kindAll') + ' (' + entries.length + ')'),
      kinds.map(function (kind) {
        return h20('button', {
          key: kind,
          type: 'button',
          className: 'rt-kind-filter',
          'aria-pressed': kindFilter === kind,
          onClick: function () { setKindFilter(kindFilter === kind ? 'all' : kind) },
        }, kind + ' (' + kindCounts[kind] + ')')
      }),
    ),
  )

  if (assets.length === 0) {
    return h20('div', { className: 'rt-list', style: { padding: 10 } },
      topology || h20(RT.Empty, {
        title: t20(lang, 'assets.empty'),
        icon: 'globe',
        hint: t20(lang, 'assets.emptyHint'),
        action: props.onScope ? { label: t20(lang, 'status.settings'), onClick: props.onScope } : null,
      }),
    )
  }

  if (filtered.length === 0) {
    return h20('div', null, head, h20(RT.Empty, {
      title: t20(lang, 'assets.filterEmpty'),
      icon: 'globe',
      hint: t20(lang, 'assets.emptyHint'),
      action: { label: t20(lang, 'assets.reset'), onClick: resetFilters },
    }))
  }

  return h20('div', { className: 'rt-list', style: { padding: 10 } }, head, topology, filtered.map(function (entry) {
    var node = entry.node
    var meta = entry.meta
    var port = meta.port ? ':' + meta.port : ''
    return h20('div', {
      key: node.id,
      className: 'rt-item rt-asset-card',
      'data-origin': entry.origin,
      'data-new': entry.isNew ? 'true' : undefined,
      role: 'button',
      tabIndex: 0,
      'aria-label': t20(lang, 'assets.openDetail') + ': ' + String(node.title || node.asset || entry.kind),
      onClick: function () { openDetail(entry) },
      onKeyDown: function (event) {
        if (event.key === 'Enter' || event.key === ' ' || event.key === 'Spacebar') {
          event.preventDefault()
          openDetail(entry)
        }
      },
    },
      h20('div', { className: 'rt-row', style: { alignItems: 'center' } },
        h20('span', { className: 'rt-origin-badge', 'data-origin': entry.origin, title: t20(lang, 'assets.origin') },
          t20(lang, 'assets.origin.' + entry.origin)),
        entry.isNew ? h20('span', { className: 'rt-new-badge', title: t20(lang, 'assets.newHint') }, t20(lang, 'assets.newBadge')) : null,
        h20('strong', { style: { fontSize: 12.5, overflowWrap: 'anywhere' } }, node.title),
        h20('span', { className: 'rt-spacer' }),
        h20('span', { className: 'rt-chip' }, entry.kind),
        h20('span', { className: 'rt-asset-open' }, t20(lang, 'common.details')),
      ),
      h20('div', { className: 'rt-mono rt-dim', style: { fontSize: 11.5, marginTop: 3, wordBreak: 'break-all' } }, node.asset || ''),
      h20('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 2 } },
        t20(lang, 'phase.' + node.phase),
        meta.service ? ' · ' + meta.service + port : (meta.port ? ' · ' + port : ''),
        meta.technology ? ' · ' + meta.technology : '',
      ),
      h20('div', { className: 'rt-asset-meta', style: { marginTop: 3 } },
        h20('span', { title: t20(lang, 'assets.firstSeen') }, t20(lang, 'assets.firstSeen') + ': ' + (entry.firstSeen ? RT.fmt.time(entry.firstSeen) : '—')),
        h20('span', null, '·'),
        h20('span', { title: t20(lang, 'assets.lastSeen') }, t20(lang, 'assets.lastSeen') + ': ' + (entry.lastSeen ? RT.fmt.time(entry.lastSeen) : '—')),
      ),
      h20('div', { className: 'rt-asset-meta', style: { marginTop: 3 } },
        h20('span', { className: 'rt-asset-source', title: t20(lang, 'assets.source') }, entry.source),
      ),
    )
  }), detailModal(detail))
}

/* -------------------------------- approvals ------------------------------- */

/* The approval modal needs its footer; render it through a wrapper so the
 * buttons stay reachable with the exact command. */
RT.components.ApprovalPrompt = function (props) {
  var pending = props.pending || []
  var confirmHook = RT.React.useState(false)
  var confirmPhase = confirmHook[0]
  var setConfirmPhase = confirmHook[1]
  RT.React.useEffect(function () { setConfirmPhase(false) }, [pending.length])
  if (pending.length === 0) return null
  var approval = pending[0]
  var engagement = props.snapshot && props.snapshot.engagement || {}
  var scope = engagement.scope || {}
  function scopeNorm(value) {
    return String(value || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/+$/, '')
  }
  var haystack = [].concat(scope.targets || [], scope.domains || [], scope.cidrs || []).map(scopeNorm).filter(Boolean)
  var target = scopeNorm(approval.target)
  var inScope = target
    ? (haystack.some(function (entry) { return target === entry || target.indexOf(entry + '/') === 0 }) ? 'yes' : 'unknown')
    : 'unknown'
  var scopeText = inScope === 'yes' ? t20(props.lang, 'approval.scopeYes') : t20(props.lang, 'approval.scopeUnknown')
  return h20(RT.Modal, {
    title: t20(props.lang, 'approval.title'),
    width: 520,
    footer: [
      h20(RT.Btn, { key: 'deny', size: 'sm', variant: 'danger', disabled: props.busy, onClick: function () { props.onResolve(approval.id, 'deny') } }, t20(props.lang, 'approval.deny')),
      h20(RT.Btn, {
        key: 'phase', size: 'sm', disabled: props.busy,
        title: t20(props.lang, 'approval.phaseWarn'),
        onClick: function () {
          if (!confirmPhase) { setConfirmPhase(true); return }
          props.onResolve(approval.id, 'phase')
        },
      }, t20(props.lang, 'approval.approvePhase')),
      h20(RT.Btn, { key: 'once', size: 'sm', variant: 'primary', disabled: props.busy, onClick: function () { props.onResolve(approval.id, 'once') } }, t20(props.lang, 'approval.approveOnce')),
    ],
  },
    h20('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(props.lang, 'approval.queue', { index: 1, total: pending.length })),
    h20('div', { className: 'rt-approval' },
      h20('div', { className: 'rt-row' },
        h20('strong', null, approval.tool),
        h20(RT.Badge, { tone: 'danger' }, approval.category),
        h20('span', { className: 'rt-spacer' }),
        h20('span', { className: 'rt-dim' }, RT.fmt.time(approval.createdAt)),
      ),
      h20('div', { className: 'rt-mono rt-code' }, approval.command),
      h20(RT.KV, { rows: [
        [t20(props.lang, 'approval.target'), approval.target],
        [t20(props.lang, 'approval.inScope'), scopeText],
        [t20(props.lang, 'approval.phase'), t20(props.lang, 'phase.' + approval.phase)],
        [t20(props.lang, 'approval.worker'), RT.fmt.shortId(approval.workerId)],
        [t20(props.lang, 'approval.rationale'), approval.rationale],
        [t20(props.lang, 'approval.impact'), approval.impact],
      ] }),
      h20('div', { className: 'rt-dim' }, t20(props.lang, 'approval.pending')),
      confirmPhase ? h20('div', { className: 'rt-warn', style: { fontSize: 11.5 } }, t20(props.lang, 'approval.phaseWarn')) : null,
    ),
  )
}

RT.components.ApprovalsDrawer = function (props) {
  var s = props.snapshot || {}
  var approvals = (s.approvals || []).slice().reverse()
  return h20(RT.Drawer, { title: t20(props.lang, 'approval.title'), icon: 'shield', onClose: props.onClose },
    approvals.length === 0 ? h20(RT.Empty, { title: t20(props.lang, 'approval.none'), icon: 'check' }) : approvals.map(function (approval) {
      var tone = approval.status === 'pending' ? 'pending' : approval.status === 'denied' ? 'denied' : 'approved'
      return h20('div', { key: approval.id, className: 'rt-item' },
        h20('div', { className: 'rt-row' },
          h20('strong', { className: 'rt-mono' }, approval.tool),
          h20('span', { className: 'rt-chip' }, approval.category),
          h20('span', { className: 'rt-spacer' }),
          h20(RT.Badge, { tone: approval.status === 'pending' ? 'danger' : 'neutral' }, t20(props.lang, 'approval.status.' + approval.status)),
        ),
        h20('div', { className: 'rt-mono rt-dim', style: { fontSize: 11.5, marginTop: 3, wordBreak: 'break-all' } }, approval.command),
        h20('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 2 } }, RT.fmt.time(approval.createdAt), approval.target ? ' · ' + approval.target : ''),
        approval.status === 'pending' ? h20('div', { className: 'rt-row', style: { marginTop: 5 } },
          h20(RT.Btn, { size: 'sm', variant: 'danger', onClick: function () { props.onResolve(approval.id, 'deny') } }, t20(props.lang, 'approval.deny')),
          h20(RT.Btn, { size: 'sm', onClick: function () { props.onResolve(approval.id, 'phase') } }, t20(props.lang, 'approval.approvePhase')),
          h20(RT.Btn, { size: 'sm', variant: 'primary', onClick: function () { props.onResolve(approval.id, 'once') } }, t20(props.lang, 'approval.approveOnce')),
        ) : null,
      )
    }),
  )
}

RT.components.InspectorHost = function (props) {
  // Placeholder replaced by 10-flow.js's NodeInspector; keeps the app resilient
  // if that module ever fails to load.
  return RT.components.NodeInspector
    ? h20(RT.components.NodeInspector, props)
    : h20('div', { className: 'rt-empty' }, t20(props.lang, 'inspector.empty'))
}

/* ===== 30-drawers.js ===== */
/* Red Team sidebar — tool manager, wordlists, OSINT, reports, audit, scope. */

var h30 = RT.h
var t30 = RT.t

/* ------------------------------- tool manager ----------------------------- */

RT.components.ToolManager = function (props) {
  var s = props.snapshot || {}
  var state = s.toolState || {}
  var runtime = state.runtime || 'unavailable'
  var docker = state.docker || {}
  var queryHook = RT.React.useState('')
  var query = queryHook[0]
  var setQuery = queryHook[1]
  var resultsHook = RT.React.useState(null)
  var results = resultsHook[0]
  var setResults = resultsHook[1]
  var noteHook = RT.React.useState(null)
  var note = noteHook[0]
  var setNote = noteHook[1]
  var busyHook = RT.React.useState('')
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var confirmHook = RT.React.useState(null)
  var confirm = confirmHook[0]
  var setConfirm = confirmHook[1]
  var logHook = RT.React.useState('')
  var log = logHook[0]
  var setLog = logHook[1]

  function run(action, payload, successKey) {
    setBusy(action)
    setNote(null)
    props.act(action, payload).then(function (response) {
      var result = response ? response.result : null
      setBusy('')
      if (result && result.ok === false) {
        setNote({ kind: 'error', text: result.error || result.hint || 'failed' })
      } else {
        setLog(result && (result.log || result.warning) ? String(result.log || result.warning).slice(0, 4000) : '')
        setNote({ kind: 'ok', text: props.t(successKey) })
      }
    }).catch(function (error) {
      setBusy('')
      setNote({ kind: 'error', text: String(error.message || error) })
    })
  }

  function search() {
    if (!query.trim()) return
    setBusy('search')
    props.act('searchTools', { query: query.trim() }).then(function (response) {
      setBusy('')
      var result = response ? response.result : null
      setResults(result && result.packages ? result.packages : [])
      if (result && result.note) setNote({ kind: 'info', text: result.note })
    }).catch(function (error) {
      setBusy('')
      setNote({ kind: 'error', text: String(error.message || error) })
    })
  }

  var packages = state.packages || []
  var installedCount = packages.filter(function (pkg) { return pkg.installed }).length

  return h30(RT.Drawer, {
    title: props.t('tools.title'),
    icon: 'bolt',
    onClose: props.onClose,
    actions: h30(RT.Btn, {
      size: 'sm', variant: 'ghost', disabled: busy === 'refreshTools',
      onClick: function () { run('refreshTools', {}, 'toast.saved') },
      title: props.t('tools.refresh'),
    }, h30(RT.Icon, { name: 'refresh' })),
  },
    h30('div', { className: 'rt-row' },
      h30(RT.Badge, { tone: runtime === 'docker' ? 'default' : runtime === 'host' ? 'safe' : 'danger' }, String(runtime).toUpperCase()),
      h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, installedCount + ' / ' + packages.length + ' ' + props.t('tools.curatedCount')),
      h30('span', { className: 'rt-spacer' }),
      h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, state.container && state.container.name ? state.container.name : ''),
    ),
    docker.available && state.container && state.container.state !== 'running'
      ? h30('div', { className: 'rt-banner safe' },
        h30('span', null, props.t('tools.setupHint')),
        h30(RT.Btn, {
          size: 'sm', variant: 'primary', disabled: busy === 'setupContainer',
          onClick: function () {
            setBusy('setupContainer')
            setNote(null)
            props.act('setupContainer', {}).then(function (response) {
              setBusy('')
              var value = response ? response.result : null
              if (value && value.ok) {
                setLog(value.sync && value.sync.copied ? 'Wordlists synced: ' + value.sync.copied.length : '')
                setNote({ kind: 'ok', text: props.t('tools.containerReady') })
              } else {
                setNote({ kind: 'error', text: (value && (value.detail || value.error)) || 'container setup failed' })
              }
            }).catch(function (error) { setBusy(''); setNote({ kind: 'error', text: String(error.message || error) }) })
          },
        }, busy === 'setupContainer' ? props.t('tools.installing') : props.t('tools.setupContainer')),
      )
      : null,
    runtime !== 'docker' ? h30('div', { className: 'rt-banner ' + (runtime === 'host' ? 'safe' : 'error') },
      props.t('tools.dockerHelp'),
      docker.error ? h30('details', { className: 'rt-dim', style: { fontSize: 11.5, flexBasis: '100%', wordBreak: 'break-word' } },
        h30('summary', null, props.t('tools.dockerError')),
        h30('div', { className: 'rt-mono', style: { marginTop: 3 } }, String(docker.error).slice(0, 240)),
      ) : null,
    ) : null,
    note ? h30('div', { className: 'rt-banner ' + (note.kind === 'error' ? 'error' : note.kind === 'ok' ? 'safe' : 'neutral') }, note.text) : null,
    h30('div', { className: 'rt-row' },
      h30(RT.Input, {
        value: query,
        placeholder: props.t('tools.search'),
        onChange: function (event) { setQuery(event.target.value) },
        onKeyDown: function (event) { if (event.key === 'Enter') search() },
        style: { flex: '1 1 220px', width: 'auto' },
      }),
      h30(RT.Btn, { size: 'sm', onClick: search, disabled: busy === 'search' }, props.t('common.search')),
    ),
    results ? h30('div', null,
      h30('div', { className: 'rt-section-title' }, props.t('tools.searchResults')),
      results.length === 0 ? h30('div', { className: 'rt-dim' }, props.t('tools.noResults')) : results.slice(0, 40).map(function (pkg) {
        return h30('div', { key: pkg.name, className: 'rt-item' },
          h30('div', { className: 'rt-row' }, h30('strong', { className: 'rt-mono' }, pkg.name), h30('span', { className: 'rt-spacer' }), h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, pkg.version || '')),
          h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, pkg.description || ''),
          h30('div', { className: 'rt-row', style: { marginTop: 4 } },
            h30(RT.Btn, {
              size: 'sm', variant: 'primary', disabled: busy === 'installTool' || runtime !== 'docker',
              onClick: function () { run('installTool', { package: pkg.name }, 'toast.installed') },
            }, props.t('tools.install')),
          ),
        )
      }),
    ) : null,
    h30('div', { className: 'rt-section-title' }, props.t('tools.catalog')),
    packages.length === 0 ? h30(RT.Empty, { title: props.t('common.loading'), hint: runtime === 'unavailable' ? props.t('tools.dockerHelp') : '' }) : packages.map(function (pkg) {
      return h30('div', { key: pkg.name, className: 'rt-item' },
        h30('div', { className: 'rt-row' },
          h30('span', { className: 'rt-dot', style: { background: pkg.installed ? 'var(--dsw-alias-state-success-primary,#2f9e6b)' : 'var(--dsw-alias-state-idle-primary,#6b7280)' } }),
          h30('strong', { className: 'rt-mono' }, pkg.name),
          h30('span', { className: 'rt-chip' }, pkg.category || 'utility'),
          h30('span', { className: 'rt-spacer' }),
          h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, pkg.installed ? (pkg.version || props.t('tools.installed')) : props.t('tools.notInstalled')),
        ),
        h30('div', { className: 'rt-row', style: { marginTop: 4 } },
          h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, pkg.size ? props.t('tools.size') + ': ' + pkg.size : '', pkg.lastUpdated ? ' · ' + pkg.lastUpdated : ''),
          h30('span', { className: 'rt-spacer' }),
          pkg.installed
            ? h30(RT.Btn, { size: 'sm', variant: 'danger', disabled: busy === 'removeTool' || runtime !== 'docker', title: props.t('tools.containerRequired'), onClick: function () { setConfirm(pkg) } }, props.t('tools.remove'))
            : h30(RT.Btn, { size: 'sm', disabled: busy === 'installTool' || runtime !== 'docker', title: props.t('tools.containerRequired'), onClick: function () { run('installTool', { package: pkg.name }, 'toast.installed') } }, props.t('tools.install')),
        ),
      )
    }),
    log ? h30('div', null, h30('div', { className: 'rt-section-title' }, props.t('tools.log')), h30('pre', { className: 'rt-code' }, log)) : null,
    confirm ? h30(RT.Modal, {
      title: props.t('tools.remove'),
      onClose: function () { setConfirm(null) },
      footer: [
        h30(RT.Btn, { key: 'cancel', size: 'sm', variant: 'ghost', onClick: function () { setConfirm(null) } }, props.t('common.cancel')),
        h30(RT.Btn, { key: 'remove', size: 'sm', variant: 'danger', onClick: function () { var pkg = confirm; setConfirm(null); run('removeTool', { package: pkg.name }, 'toast.removed') } }, props.t('tools.remove')),
      ],
    }, props.t('tools.confirmRemove', { name: confirm.name })) : null,
  )
}

/* -------------------------------- wordlists ------------------------------- */

var WORDLIST_AI_CATEGORIES = ['dir', 'dns', 'passwords', 'usernames', 'lfi', 'sqli', 'xss', 'api']
var WORDLIST_AI_COUNT_MIN = 20
var WORDLIST_AI_COUNT_MAX = 500
var WORDLIST_AI_COUNT_DEFAULT = 200
var WORDLIST_AI_CONTEXT_MAX = 40
var WORDLIST_AI_FEEDBACK_MAX = 200
var WORDLIST_AI_CANDIDATES_MAX = 500

/** Clamp a requested candidate count into the drawer's supported range. */
function wordlistAiCount(value) {
  var parsed = Math.round(Number(value))
  if (!isFinite(parsed)) return WORDLIST_AI_COUNT_DEFAULT
  return Math.min(WORDLIST_AI_COUNT_MAX, Math.max(WORDLIST_AI_COUNT_MIN, parsed))
}

/** Feedback responses may carry totals or the submitted arrays. */
function wordlistAiTotal(value, fallback) {
  if (value === undefined || value === null) return fallback
  if (Array.isArray(value)) return value.length
  var parsed = Number(value)
  return isFinite(parsed) ? parsed : fallback
}

/** Split textarea text into unique, trimmed lines and cap the result. */
function wordlistAiLines(text, cap) {
  var seen = {}
  var lines = []
  RT.splitLines(text).forEach(function (line) {
    if (lines.length >= cap) return
    var key = line.toLowerCase()
    if (seen[key]) return
    seen[key] = true
    lines.push(line)
  })
  return lines
}

function wordlistAiPush(store, value, limit) {
  if (value === undefined || value === null) return
  var values = Array.isArray(value) ? value : [value]
  values.forEach(function (entry) {
    if (store.length >= limit) return
    var text = String(entry === undefined || entry === null ? '' : entry).trim()
    if (!text || store.indexOf(text) !== -1) return
    store.push(text)
  })
}

/** Technologies recorded on engagement assets (bounded, best effort). */
function wordlistAiTechnologies(assets) {
  var out = []
  var items = assets || []
  items.forEach(function (asset) {
    if (!asset || typeof asset !== 'object') return
    var meta = asset.meta && typeof asset.meta === 'object' ? asset.meta : {}
    wordlistAiPush(out, meta.technology, 12)
    wordlistAiPush(out, meta.technologies, 12)
    wordlistAiPush(out, asset.technology, 12)
  })
  return out
}

/** Paths observed on engagement assets, offered as optional AI context. */
function wordlistAiObservedPaths(assets) {
  var out = []
  var items = assets || []
  items.forEach(function (asset) {
    if (!asset || typeof asset !== 'object') return
    var meta = asset.meta && typeof asset.meta === 'object' ? asset.meta : {}
    wordlistAiPush(out, meta.observedPaths, WORDLIST_AI_CONTEXT_MAX)
    wordlistAiPush(out, meta.paths, WORDLIST_AI_CONTEXT_MAX)
    wordlistAiPush(out, meta.path, WORDLIST_AI_CONTEXT_MAX)
  })
  return out
}

/** Engagement context preview, shown only when the operator consents. */
function wordlistAiContext(snapshot) {
  var engagement = (snapshot && snapshot.engagement) || {}
  var scope = engagement.scope || {}
  var targets = (scope.targets || []).concat(scope.domains || [])
  return {
    target: targets.length > 0 ? String(targets[0]) : '',
    technologies: wordlistAiTechnologies(snapshot && snapshot.assets),
    observedPaths: wordlistAiObservedPaths(snapshot && snapshot.assets),
  }
}

/**
 * Context fragment for `enhanceWordlist`. Scope, technologies and observed
 * paths are attached only after the consent checkbox is ticked; without it the
 * request carries the category, count and instruction only.
 */
function wordlistAiContextPayload(context, consent) {
  if (!consent) return {}
  var payload = {}
  if (context.target) payload.target = context.target
  if (context.technologies.length > 0) payload.technologies = context.technologies.slice(0, 12)
  if (context.observedPaths.length > 0) payload.observedPaths = context.observedPaths.slice(0, WORDLIST_AI_CONTEXT_MAX)
  payload.consent = true
  return payload
}

RT.components.Wordlists = function (props) {
  var s = props.snapshot || {}
  var lists = (s.wordlists || []).slice().sort(function (a, b) {
    var aiA = a && a.source === 'ai' ? 0 : 1
    var aiB = b && b.source === 'ai' ? 0 : 1
    if (aiA !== aiB) return aiA - aiB
    var created = String((b && b.createdAt) || '').localeCompare(String((a && a.createdAt) || ''))
    if (created !== 0) return created
    return String((a && a.name) || '').localeCompare(String((b && b.name) || ''))
  })
  var previewHook = RT.React.useState(null)
  var preview = previewHook[0]
  var setPreview = previewHook[1]
  var uploadHook = RT.React.useState(null)
  var upload = uploadHook[0]
  var setUpload = uploadHook[1]
  var busyHook = RT.React.useState('')
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var noteHook = RT.React.useState(null)
  var note = noteHook[0]
  var setNote = noteHook[1]
  var fileRef = RT.React.useRef(null)
  var aiOpenHook = RT.React.useState(false)
  var aiOpen = aiOpenHook[0]
  var setAiOpen = aiOpenHook[1]
  var aiStatusHook = RT.React.useState(null)
  var aiStatus = aiStatusHook[0]
  var setAiStatus = aiStatusHook[1]
  var aiStatusErrorHook = RT.React.useState('')
  var aiStatusError = aiStatusErrorHook[0]
  var setAiStatusError = aiStatusErrorHook[1]
  var aiTried = RT.React.useRef(false)
  var aiMounted = RT.React.useRef(true)
  var aiBaseHook = RT.React.useState('')
  var aiBase = aiBaseHook[0]
  var setAiBase = aiBaseHook[1]
  var aiCategoryHook = RT.React.useState(WORDLIST_AI_CATEGORIES[0])
  var aiCategory = aiCategoryHook[0]
  var setAiCategory = aiCategoryHook[1]
  var aiCountHook = RT.React.useState(String(WORDLIST_AI_COUNT_DEFAULT))
  var aiCount = aiCountHook[0]
  var setAiCount = aiCountHook[1]
  var aiInstructionHook = RT.React.useState('')
  var aiInstruction = aiInstructionHook[0]
  var setAiInstruction = aiInstructionHook[1]
  var aiConsentHook = RT.React.useState(false)
  var aiConsent = aiConsentHook[0]
  var setAiConsent = aiConsentHook[1]
  var aiBusyHook = RT.React.useState(false)
  var aiBusy = aiBusyHook[0]
  var setAiBusy = aiBusyHook[1]
  var aiErrorHook = RT.React.useState(null)
  var aiError = aiErrorHook[0]
  var setAiError = aiErrorHook[1]
  var aiResultHook = RT.React.useState(null)
  var aiResult = aiResultHook[0]
  var setAiResult = aiResultHook[1]
  var aiFeedbackHook = RT.React.useState({})
  var aiFeedback = aiFeedbackHook[0]
  var setAiFeedback = aiFeedbackHook[1]
  var feedbackHook = RT.React.useState(null)
  var feedbackList = feedbackHook[0]
  var setFeedbackList = feedbackHook[1]
  var feedbackHitsHook = RT.React.useState('')
  var feedbackHits = feedbackHitsHook[0]
  var setFeedbackHits = feedbackHitsHook[1]
  var feedbackMissesHook = RT.React.useState('')
  var feedbackMisses = feedbackMissesHook[0]
  var setFeedbackMisses = feedbackMissesHook[1]
  var feedbackBusyHook = RT.React.useState(false)
  var feedbackBusy = feedbackBusyHook[0]
  var setFeedbackBusy = feedbackBusyHook[1]

  function openPreview(item) {
    RT.api('/dsh-redteam/wordlist?sessionId=' + encodeURIComponent(props.sessionId) + '&id=' + encodeURIComponent(item.id) + '&lines=120')
      .then(function (result) { setPreview(result) })
      .catch(function (error) { setNote({ kind: 'error', text: String(error.message || error) }) })
  }

  function copyPath(item) {
    RT.copyText(item.containerPath || item.hostPath).then(function (ok) {
      setNote({ kind: ok ? 'ok' : 'error', text: ok ? props.t('wordlists.copied') : props.t('common.error') })
    })
  }

  function uploadFile(file) {
    if (!file) return
    setBusy('upload')
    file.text().then(function (text) {
      return fetch('/dsh-redteam/wordlist/upload', {
        method: 'POST',
        headers: {
          'content-type': 'text/plain',
          'x-redteam-session': props.sessionId,
          'x-redteam-name': file.name,
          'x-redteam-category': upload && upload.category ? upload.category : 'custom',
        },
        body: text,
      })
    }).then(function (response) {
      return response.json().then(function (body) {
        if (!response.ok) throw new Error(body.error || 'upload failed')
        setBusy('')
        setNote({ kind: 'ok', text: props.t('toast.saved') })
        props.onReload()
      })
    }).catch(function (error) {
      setBusy('')
      setNote({ kind: 'error', text: String(error.message || error) })
    })
  }

  /* ----------------------------- AI enhancement ---------------------------- */

  var context = wordlistAiContext(s)
  var ai = s.ai || aiStatus || null
  var aiReady = Boolean(ai && ai.enabled && ai.available)
  var aiCandidates = aiResult && Array.isArray(aiResult.candidates) ? aiResult.candidates.slice(0, WORDLIST_AI_CANDIDATES_MAX) : []
  var aiStatusText = ''
  if (ai) {
    if (aiReady) {
      aiStatusText = props.t('wordlists.ai.ready')
      if (ai.provider || ai.model) {
        aiStatusText += ' · ' + props.t('wordlists.ai.provider', { provider: ai.provider || '—', model: ai.model || '—' })
      }
    } else if (ai.enabled === false) {
      aiStatusText = props.t('wordlists.ai.disabled')
      if (ai.reason) aiStatusText += ' · ' + String(ai.reason)
    } else {
      aiStatusText = props.t('wordlists.ai.unavailable')
      if (ai.reason) aiStatusText += ' · ' + String(ai.reason)
    }
  } else if (aiStatusError) {
    aiStatusText = props.t('wordlists.ai.unavailable') + ' · ' + aiStatusError
  } else {
    aiStatusText = props.t('common.loading')
  }

  RT.React.useEffect(function () {
    aiMounted.current = true
    return function () { aiMounted.current = false }
  }, [])

  RT.React.useEffect(function () {
    if (s.ai || aiStatus || aiTried.current) return undefined
    aiTried.current = true
    if (typeof props.act !== 'function') {
      setAiStatusError('act-unavailable')
      return undefined
    }
    props.act('wordlistAiStatus').then(function (response) {
      if (!aiMounted.current) return
      var value = response && response.result ? response.result : null
      if (value && typeof value === 'object') setAiStatus(value)
      else setAiStatusError('empty-status')
    }).catch(function (error) {
      if (!aiMounted.current) return
      setAiStatusError(String((error && error.message) || error))
    })
  }, [s.ai, aiStatus, props.act])

  function onBaseChange(event) {
    var next = event.target.value
    setAiBase(next)
    if (!next) return
    for (var index = 0; index < lists.length; index += 1) {
      if (lists[index] && lists[index].id === next) {
        if (lists[index].category) setAiCategory(lists[index].category)
        return
      }
    }
  }

  function generateAi() {
    if (aiBusy || !aiReady) return
    var count = wordlistAiCount(aiCount)
    setAiCount(String(count))
    setAiError(null)
    setAiResult(null)
    var payload = { count: count, instruction: aiInstruction.trim() }
    var baseItem = null
    for (var index = 0; index < lists.length; index += 1) {
      if (lists[index] && lists[index].id === aiBase) { baseItem = lists[index]; break }
    }
    if (baseItem) {
      payload.listId = baseItem.id
      payload.category = baseItem.category || aiCategory
    } else {
      payload.category = aiCategory
    }
    var contextPayload = wordlistAiContextPayload(context, aiConsent)
    Object.keys(contextPayload).forEach(function (key) { payload[key] = contextPayload[key] })
    setAiBusy(true)
    props.act('enhanceWordlist', payload).then(function (response) {
      setAiBusy(false)
      var value = response ? response.result : null
      if (!value) {
        setAiError({ error: props.t('wordlists.ai.unavailable'), detail: '' })
        return
      }
      if (value.ok === false) {
        setAiError({ error: value.error || props.t('wordlists.ai.error'), detail: value.detail || '' })
        return
      }
      setAiError(null)
      setAiResult(value)
      if (typeof props.onReload === 'function') props.onReload()
    }).catch(function (error) {
      setAiBusy(false)
      setAiError({ error: String((error && error.message) || error), detail: '' })
    })
  }

  function copyAiCandidates() {
    RT.copyText(aiCandidates.join('\n')).then(function (ok) {
      setNote({ kind: ok ? 'ok' : 'error', text: ok ? props.t('common.copied') : props.t('common.error') })
    })
  }

  function openFeedback(item) {
    setFeedbackList(item)
    setFeedbackHits('')
    setFeedbackMisses('')
  }

  function saveFeedback() {
    if (!feedbackList || feedbackBusy) return
    var listId = feedbackList.id
    var hits = wordlistAiLines(feedbackHits, WORDLIST_AI_FEEDBACK_MAX)
    var misses = wordlistAiLines(feedbackMisses, WORDLIST_AI_FEEDBACK_MAX)
    setFeedbackBusy(true)
    props.act('wordlistFeedback', { listId: listId, hits: hits, misses: misses }).then(function (response) {
      setFeedbackBusy(false)
      var value = response ? response.result : null
      if (value && value.ok === false) {
        setNote({ kind: 'error', text: value.error || props.t('wordlists.ai.error') })
        return
      }
      var saved = {
        hits: wordlistAiTotal(value && value.hits, hits.length),
        misses: wordlistAiTotal(value && value.misses, misses.length),
      }
      setAiFeedback(function (previous) {
        var next = Object.assign({}, previous)
        next[listId] = saved
        return next
      })
      setFeedbackList(null)
      setNote({ kind: 'ok', text: props.t('wordlists.ai.feedbackSaved', { hits: saved.hits, misses: saved.misses }) })
      if (typeof props.onReload === 'function') props.onReload()
    }).catch(function (error) {
      setFeedbackBusy(false)
      setNote({ kind: 'error', text: String((error && error.message) || error) })
    })
  }

  function listMeta(item) {
    var meta = item.meta && typeof item.meta === 'object' ? item.meta : {}
    var local = aiFeedback[item.id]
    return {
      model: meta.model || item.model || '',
      generatedAt: meta.generatedAt || item.generatedAt || '',
      hits: local && local.hits !== undefined ? local.hits : (meta.hits !== undefined ? meta.hits : null),
      misses: local && local.misses !== undefined ? local.misses : (meta.misses !== undefined ? meta.misses : null),
    }
  }

  return h30(RT.Drawer, { title: props.t('wordlists.title'), icon: 'folder', onClose: props.onClose },
    h30('div', { className: 'rt-item', 'data-rt-wordlist-ai': 'panel' },
      h30('div', { className: 'rt-row', style: { alignItems: 'flex-start' } },
        h30('button', {
          type: 'button',
          className: 'rt-btn sm ghost',
          'aria-expanded': aiOpen,
          'aria-controls': aiOpen ? 'rt-wordlist-ai-panel' : undefined,
          onClick: function () { setAiOpen(!aiOpen) },
          title: props.t('wordlists.ai.title'),
          style: { paddingLeft: 2, paddingRight: 4 },
        },
          h30('span', { style: { display: 'inline-flex', transform: aiOpen ? 'rotate(90deg)' : 'rotate(0deg)', transition: 'transform .12s ease' } },
            h30(RT.Icon, { name: 'chevron', size: 12 }),
          ),
          h30('strong', null, props.t('wordlists.ai.title')),
        ),
        h30(RT.Badge, { tone: 'neutral' }, props.t('wordlists.ai.source')),
        h30('span', { className: 'rt-spacer' }),
      ),
      h30('div', { className: 'rt-row', style: { marginTop: 3 } },
        h30('span', { className: aiReady ? 'rt-ok' : 'rt-dim', style: { fontSize: 11.5, minWidth: 0, wordBreak: 'break-word' } }, aiStatusText),
      ),
      aiOpen ? h30('div', { id: 'rt-wordlist-ai-panel', className: 'rt-col', style: { gap: 8, marginTop: 8, minWidth: 0 } },
        h30('div', { className: 'rt-dim', style: { fontSize: 11.5, wordBreak: 'break-word' } }, props.t('wordlists.ai.subtitle')),
        h30('div', { className: 'rt-col', style: { gap: 6 } },
          h30(RT.Field, { label: props.t('wordlists.ai.base') },
            h30(RT.Select, {
              value: aiBase,
              onChange: onBaseChange,
              'aria-label': props.t('wordlists.ai.base'),
            },
              h30('option', { value: '' }, props.t('wordlists.ai.category')),
              lists.map(function (item) {
                return h30('option', { key: item.id, value: item.id }, (item.name || item.id) + ' · ' + (item.category || 'custom'))
              }),
            ),
          ),
          aiBase ? null : h30(RT.Field, { label: props.t('wordlists.category') },
            h30(RT.Select, {
              value: aiCategory,
              onChange: function (event) { setAiCategory(event.target.value) },
              'aria-label': props.t('wordlists.category'),
            },
              WORDLIST_AI_CATEGORIES.map(function (category) {
                return h30('option', { key: category, value: category }, category)
              }),
            ),
          ),
        ),
        h30('div', { className: 'rt-row', style: { alignItems: 'flex-end', gap: 8 } },
          h30('div', { style: { flex: '0 1 120px', minWidth: 92 } },
            h30(RT.Field, { label: props.t('wordlists.ai.count') },
              h30(RT.Input, {
                type: 'number',
                min: WORDLIST_AI_COUNT_MIN,
                max: WORDLIST_AI_COUNT_MAX,
                step: 10,
                inputMode: 'numeric',
                value: aiCount,
                onChange: function (event) { setAiCount(event.target.value) },
                onBlur: function () { setAiCount(String(wordlistAiCount(aiCount))) },
                'aria-label': props.t('wordlists.ai.count'),
              }),
            ),
          ),
          h30('button', {
            type: 'button',
            className: 'rt-btn primary sm',
            disabled: aiBusy || !aiReady,
            'aria-busy': aiBusy ? 'true' : 'false',
            onClick: generateAi,
            title: aiReady ? props.t('wordlists.ai.generate') : aiStatusText,
            style: { marginLeft: 'auto' },
          },
            h30(RT.Icon, { name: 'bolt', size: 12 }),
            aiBusy ? props.t('wordlists.ai.generating') : props.t('wordlists.ai.generate'),
          ),
        ),
        h30(RT.Field, { label: props.t('wordlists.ai.instruction') },
          h30(RT.Textarea, {
            value: aiInstruction,
            rows: 2,
            placeholder: props.t('wordlists.ai.instructionPlaceholder'),
            onChange: function (event) { setAiInstruction(event.target.value) },
            style: { minHeight: 52 },
          }),
        ),
        h30('div', { className: 'rt-col', style: { gap: 3, minWidth: 0 } },
          h30('label', { className: 'rt-row', style: { alignItems: 'flex-start', gap: 7, fontSize: 11.5 } },
            h30('input', {
              type: 'checkbox',
              checked: aiConsent,
              onChange: function (event) { setAiConsent(event.target.checked) },
              style: { marginTop: 2 },
            }),
            h30('span', null, props.t('wordlists.ai.includeContext')),
          ),
          h30('div', { className: 'rt-dim', style: { fontSize: 11.5, wordBreak: 'break-word' } }, props.t('wordlists.ai.includeContextHint')),
          aiConsent ? h30('div', { className: 'rt-row', style: { gap: 4, marginTop: 2, minWidth: 0 } },
            context.target ? h30('span', { className: 'rt-chip rt-mono', title: context.target, style: { maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis', display: 'inline-block' } }, context.target) : null,
            context.technologies.slice(0, 6).map(function (technology) {
              return h30('span', { key: technology, className: 'rt-chip' }, technology)
            }),
            context.observedPaths.slice(0, 3).map(function (path) {
              return h30('span', { key: path, className: 'rt-chip rt-mono', title: path, style: { maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis', display: 'inline-block' } }, path)
            }),
            context.observedPaths.length > 3 ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, '+' + (context.observedPaths.length - 3)) : null,
          ) : null,
        ),
        h30('div', { 'aria-live': 'polite', 'aria-atomic': 'true', className: 'rt-col', style: { gap: 6, minWidth: 0 } },
          aiError && aiError.error === 'consent-required'
            ? h30('div', { className: 'rt-banner safe' }, props.t('wordlists.ai.consentRequired'))
            : aiError
              ? h30('div', { className: 'rt-banner error' },
                h30('span', null, props.t('wordlists.ai.error') + (aiError.error ? ': ' + aiError.error : '')),
                aiError.detail ? h30('div', { className: 'rt-mono', style: { flexBasis: '100%', wordBreak: 'break-word', maxHeight: 90, overflow: 'auto' } }, String(aiError.detail).slice(0, 600)) : null,
              )
              : null,
          aiResult ? h30('div', { className: 'rt-col', style: { gap: 5, minWidth: 0 } },
            h30('div', { className: 'rt-row' },
              h30('strong', null, props.t('wordlists.ai.result')),
              h30('span', { className: 'rt-spacer' }),
              aiResult.provider || aiResult.model
                ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5, wordBreak: 'break-word' } }, props.t('wordlists.ai.provider', { provider: aiResult.provider || '—', model: aiResult.model || '—' }))
                : null,
            ),
            h30('div', { className: 'rt-row' },
              h30(RT.Badge, { tone: 'default' }, props.t('wordlists.ai.added', { n: Number(aiResult.added) || 0 })),
              h30(RT.Badge, { tone: 'neutral' }, props.t('wordlists.ai.overlap', { n: Number(aiResult.overlap) || 0 })),
            ),
            aiResult.list ? h30('div', { className: 'rt-dim rt-mono', style: { fontSize: 11.5, wordBreak: 'break-all' } },
              props.t('wordlists.ai.savedAs', { name: aiResult.list.name || aiResult.list.id || '' }),
              aiResult.list.containerPath ? h30('div', { style: { wordBreak: 'break-all' } }, aiResult.list.containerPath) : null,
            ) : null,
            aiCandidates.length > 0 ? h30('div', { className: 'rt-col', style: { gap: 4, minWidth: 0 } },
              h30('div', { className: 'rt-row' },
                h30('span', { className: 'rt-section-title', style: { margin: 0 } }, props.t('wordlists.ai.preview') + ' · ' + aiCandidates.length),
                h30('span', { className: 'rt-spacer' }),
                h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: copyAiCandidates, title: props.t('common.copy') },
                  h30(RT.Icon, { name: 'copy' }),
                  props.t('common.copy'),
                ),
              ),
              h30('pre', { className: 'rt-code', style: { maxHeight: 240, overflow: 'auto', margin: 0 } }, aiCandidates.join('\n')),
            ) : null,
          ) : null,
        ),
        h30('div', { className: 'rt-dim', style: { fontSize: 11.5, wordBreak: 'break-word' } },
          props.t('wordlists.ai.adapt') + ' · ',
          h30('code', { className: 'rt-mono' }, 'pentest_wordlist_adapt'),
          ' — ',
          props.t('wordlists.ai.adaptHint'),
        ),
      ) : null,
    ),
    h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('wordlists.legal')),
    note ? h30('div', { className: 'rt-banner ' + (note.kind === 'error' ? 'error' : 'safe') }, note.text) : null,
    h30('div', { className: 'rt-row' },
      h30('select', {
        className: 'rt-select', style: { width: 'auto' },
        onChange: function (event) { setUpload({ category: event.target.value, name: '' }) },
        defaultValue: 'custom',
        'aria-label': props.t('wordlists.category'),
      },
        ['custom', 'dir', 'dns', 'passwords', 'usernames', 'lfi', 'sqli', 'xss', 'api'].map(function (category) {
          return h30('option', { key: category, value: category }, category)
        }),
      ),
      h30('input', {
        ref: fileRef, type: 'file', style: { display: 'none' },
        onChange: function (event) { uploadFile(event.target.files && event.target.files[0]) },
      }),
      h30(RT.Btn, { size: 'sm', disabled: busy === 'upload', onClick: function () { if (fileRef.current) fileRef.current.click() } }, h30(RT.Icon, { name: 'upload' }), busy === 'upload' ? props.t('wordlists.uploading') : props.t('wordlists.upload')),
      h30(RT.Btn, {
        size: 'sm', variant: 'ghost', disabled: busy === 'syncWordlists',
        onClick: function () {
          setBusy('syncWordlists')
          props.act('syncWordlists', {}).then(function (result) {
            setBusy('')
            setNote({ kind: 'ok', text: props.t('toast.synced') })
            void result
          }).catch(function (error) { setBusy(''); setNote({ kind: 'error', text: String(error.message || error) }) })
        },
      }, props.t('wordlists.sync')),
    ),
    lists.length === 0 ? h30(RT.Empty, { title: props.t('wordlists.empty'), icon: 'folder' }) : lists.map(function (item) {
      var info = listMeta(item)
      var isAi = item.source === 'ai'
      return h30('div', { key: item.id, className: 'rt-item' },
        h30('div', { className: 'rt-row' },
          h30('strong', null, item.name || item.id),
          h30('span', { className: 'rt-chip' }, item.category || 'custom'),
          isAi ? h30(RT.Badge, { tone: 'default' }, props.t('wordlists.ai.source')) : null,
          h30('span', { className: 'rt-spacer' }),
          h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, item.lines ? item.lines + ' ' + props.t('wordlists.lines') : '', item.size ? ' · ' + RT.fmt.bytes(item.size) : ''),
        ),
        h30('div', { className: 'rt-dim rt-mono', style: { fontSize: 11.5, marginTop: 2, wordBreak: 'break-all' } }, item.containerPath || item.hostPath || ''),
        isAi ? h30('div', { className: 'rt-row', style: { marginTop: 2, gap: 6 } },
          info.model ? h30('span', { className: 'rt-dim rt-mono', style: { fontSize: 11.5, wordBreak: 'break-all' } }, info.model) : null,
          info.generatedAt ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, RT.fmt.time(info.generatedAt)) : null,
          info.hits !== null || info.misses !== null
            ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } },
              props.t('wordlists.ai.hits') + ': ' + String(info.hits === null ? 0 : info.hits) + ' · ' + props.t('wordlists.ai.misses') + ': ' + String(info.misses === null ? 0 : info.misses))
            : null,
        ) : null,
        h30('div', { className: 'rt-row', style: { marginTop: 4 } },
          h30(RT.Btn, { size: 'sm', onClick: function () { openPreview(item) } }, props.t('wordlists.preview')),
          h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { copyPath(item) } }, h30(RT.Icon, { name: 'copy' }), props.t('wordlists.copy')),
          isAi ? h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { openFeedback(item) } }, props.t('wordlists.ai.recordResult')) : null,
        ),
      )
    }),
    preview ? h30(RT.Modal, {
      title: (preview.name || preview.id) + ' — ' + props.t('wordlists.preview'),
      onClose: function () { setPreview(null) },
      width: 620,
      footer: h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setPreview(null) } }, props.t('common.close')),
    },
      h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, (preview.lines || []).length + ' ' + props.t('wordlists.linesShown')),
      h30('pre', { className: 'rt-code', style: { maxHeight: 420 } }, (preview.lines || []).join('\n')),
    ) : null,
    feedbackList ? h30(RT.Modal, {
      title: (feedbackList.name || feedbackList.id) + ' — ' + props.t('wordlists.ai.recordResult'),
      onClose: function () { setFeedbackList(null) },
      footer: [
        h30(RT.Btn, { key: 'cancel', size: 'sm', variant: 'ghost', onClick: function () { setFeedbackList(null) } }, props.t('common.cancel')),
        h30(RT.Btn, { key: 'save', size: 'sm', variant: 'primary', disabled: feedbackBusy, onClick: saveFeedback }, props.t('common.save')),
      ],
    },
      h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, (feedbackList.name || feedbackList.id) + ' · ' + (feedbackList.category || 'custom')),
      h30(RT.Field, { label: props.t('wordlists.ai.hits') },
        h30(RT.Textarea, {
          value: feedbackHits,
          rows: 4,
          placeholder: props.t('wordlists.ai.hits'),
          onChange: function (event) { setFeedbackHits(event.target.value) },
          style: { minHeight: 72 },
        }),
      ),
      h30(RT.Field, { label: props.t('wordlists.ai.misses') },
        h30(RT.Textarea, {
          value: feedbackMisses,
          rows: 3,
          placeholder: props.t('wordlists.ai.misses'),
          onChange: function (event) { setFeedbackMisses(event.target.value) },
          style: { minHeight: 60 },
        }),
      ),
    ) : null,
  )
}

/* ---------------------------------- OSINT --------------------------------- */

RT.components.Osint = function (props) {
  var s = props.snapshot || {}
  var services = (s.osint && s.osint.services) || []
  var filterHook = RT.React.useState('all')
  var filter = filterHook[0]
  var setFilter = filterHook[1]
  var categories = ['all']
  services.forEach(function (service) { if (service.category && categories.indexOf(service.category) < 0) categories.push(service.category) })
  var visible = filter === 'all' ? services : services.filter(function (service) { return service.category === filter })
  var keyHook = RT.React.useState({})
  var keyDraft = keyHook[0]
  var setKeyDraft = keyHook[1]
  var queryHook = RT.React.useState({})
  var queryDraft = queryHook[0]
  var setQueryDraft = queryHook[1]
  var resultHook = RT.React.useState(null)
  var result = resultHook[0]
  var setResult = resultHook[1]
  var busyHook = RT.React.useState('')
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var noteHook = RT.React.useState(null)
  var note = noteHook[0]
  var setNote = noteHook[1]
  var configuredHook = RT.React.useState({})
  var configuredDraft = configuredHook[0]
  var setConfiguredDraft = configuredHook[1]

  function configuredOf(service) {
    return configuredDraft[service.id] !== undefined ? configuredDraft[service.id] : service.configured === true
  }

  function setConfigured(serviceId, value) {
    setConfiguredDraft(Object.assign({}, configuredDraft, { [serviceId]: value === true }))
  }

  // Read the Host's post-action snapshot: the answer to "did the key really
  // land" comes from the Host, never from an assumed success.
  function reportedConfigured(response, serviceId) {
    var state = response && response.state
    var list = state && state.osint && state.osint.services
    if (!Array.isArray(list)) return null
    for (var index = 0; index < list.length; index += 1) {
      if (list[index] && list[index].id === serviceId) return list[index].configured === true
    }
    return null
  }

  function syncConfigured(response) {
    var state = response && response.state
    var list = state && state.osint && state.osint.services
    if (!Array.isArray(list)) return
    var next = Object.assign({}, configuredDraft)
    list.forEach(function (item) { if (item && item.id) next[item.id] = item.configured === true })
    setConfiguredDraft(next)
  }

  function saveKey(service) {
    var value = keyDraft[service.id]
    if (!value) return
    setBusy('key:' + service.id)
    props.act('osintSetKey', { service: service.id, key: value }).then(function (response) {
      setBusy('')
      var result = response && response.result
      if (result && result.ok === false) {
        setNote({ kind: 'error', text: result.detail || result.error || props.t('common.error') })
        return
      }
      var reported = reportedConfigured(response, service.id)
      var configured = reported === null ? true : reported
      setConfigured(service.id, configured)
      setKeyDraft(Object.assign({}, keyDraft, { [service.id]: '' }))
      setNote({ kind: configured ? 'ok' : 'error', text: configured ? props.t('toast.saved') : props.t('osint.notConfigured') })
      if (props.onSaved) props.onSaved()
    }).catch(function (error) { setBusy(''); setNote({ kind: 'error', text: String(error.message || error) }) })
  }

  function clearKey(service) {
    setBusy('clear:' + service.id)
    props.act('osintClearKey', { service: service.id }).then(function (response) {
      setBusy('')
      var result = response && response.result
      if (result && result.ok === false) {
        setNote({ kind: 'error', text: result.detail || result.error || props.t('common.error') })
        return
      }
      var reported = reportedConfigured(response, service.id)
      setConfigured(service.id, reported === null ? false : reported)
      setKeyDraft(Object.assign({}, keyDraft, { [service.id]: '' }))
      setNote({ kind: 'ok', text: props.t('toast.removed') })
      if (props.onSaved) props.onSaved()
    }).catch(function (error) { setBusy(''); setNote({ kind: 'error', text: String(error.message || error) }) })
  }

  function refresh() {
    setBusy('refresh')
    if (typeof props.onReload === 'function') {
      props.onReload()
      setBusy('')
      setConfiguredDraft({})
      setNote({ kind: 'ok', text: props.t('common.refresh') })
      return
    }
    // `refreshTools` is a read-only Host action; its response carries a fresh
    // snapshot, which RT.useActions already applies to the panel.
    Promise.resolve(props.act('refreshTools', {})).then(function (response) {
      setBusy('')
      syncConfigured(response)
      setNote({ kind: 'ok', text: props.t('common.refresh') })
    }).catch(function (error) { setBusy(''); setNote({ kind: 'error', text: String(error.message || error) }) })
  }

  function lookup(service) {
    var query = (queryDraft[service.id] || '').trim()
    if (!query) return
    setBusy('lookup:' + service.id)
    props.act('osintLookup', { service: service.id, query: query }).then(function (response) {
      setBusy('')
      var value = response ? response.result : null
      if (value && value.ok === false) {
        setNote({ kind: 'error', text: value.error || props.t('osint.lookupFailed') })
        setResult(null)
      } else {
        setNote({ kind: 'ok', text: props.t('osint.facts', { n: value && value.factIds ? value.factIds.length : 0 }) })
        setResult({ service: service.name, data: value ? value.data : null })
      }
    }).catch(function (error) { setBusy(''); setNote({ kind: 'error', text: String(error.message || error) }) })
  }

  return h30(RT.Drawer, { title: props.t('osint.title'), icon: 'globe', onClose: props.onClose },
    h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('osint.keyHelp')),
    note ? h30('div', { className: 'rt-banner ' + (note.kind === 'error' ? 'error' : 'safe') }, note.text) : null,
    services.length ? h30('div', { className: 'rt-row', style: { flexWrap: 'wrap', gap: 5, margin: '6px 0 2px' } }, categories.map(function (category) { return h30('button', { key: category, type: 'button', className: 'rt-chip', 'aria-pressed': filter === category, onClick: function () { setFilter(category) }, style: { cursor: 'pointer' } }, category === 'all' ? props.t('osint.all') : category + ' · ' + services.filter(function (service) { return service.category === category }).length) }),
      h30(RT.Btn, { size: 'sm', variant: 'ghost', disabled: busy === 'refresh', onClick: refresh, style: { marginLeft: 'auto' } }, props.t('common.refresh'))) : null,
    filter === 'darkweb' || filter === 'breach' ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5, margin: '4px 0' } }, props.t('osint.legalWarning')) : null,
    services.length === 0 ? h30(RT.Empty, { title: props.t('osint.empty'), icon: 'globe' }) : visible.map(function (service) {
      return h30('div', { key: service.id, className: 'rt-item' },
        h30('div', { className: 'rt-row' },
          h30('strong', null, service.name || service.id),
          h30('span', { className: 'rt-chip' }, service.category || 'osint'),
          service.darkweb ? h30(RT.Badge, { tone: 'safe' }, props.t('osint.darkweb')) : null,
          service.leak ? h30(RT.Badge, { tone: 'danger' }, props.t('osint.leak')) : null,
          h30('span', { className: 'rt-spacer' }),
          h30(RT.Badge, { tone: configuredOf(service) ? 'default' : 'neutral' }, configuredOf(service) ? props.t('osint.configured') : props.t('osint.notConfigured')),
          service.paid ? h30(RT.Badge, { tone: 'safe' }, props.t('osint.paid')) : null,
        ),
        service.quota !== undefined && service.quota !== null ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('osint.quota') + ': ' + String(service.quota), service.usage !== undefined ? ' · ' + String(service.usage) : '') : null,
        service.lastError ? h30('div', { className: 'rt-err', style: { fontSize: 11.5 } }, String(service.lastError).slice(0, 200)) : null,
        h30('div', { className: 'rt-row', style: { marginTop: 5 } },
          h30(RT.Input, {
            type: 'password', placeholder: props.t('osint.keyPlaceholder'),
            value: keyDraft[service.id] || '',
            onChange: function (event) { setKeyDraft(Object.assign({}, keyDraft, { [service.id]: event.target.value })) },
            style: { flex: '1 1 100%' },
          }),
          h30(RT.Btn, { size: 'sm', disabled: busy === 'key:' + service.id, onClick: function () { saveKey(service) } }, props.t('osint.saveKey')),
          h30(RT.Btn, { size: 'sm', variant: 'ghost', disabled: busy === 'clear:' + service.id, onClick: function () { clearKey(service) } }, props.t('osint.clearKey')),
        ),
        h30('div', { className: 'rt-row', style: { marginTop: 4 } },
          h30(RT.Input, {
            placeholder: props.t('osint.query'),
            value: queryDraft[service.id] || '',
            onChange: function (event) { setQueryDraft(Object.assign({}, queryDraft, { [service.id]: event.target.value })) },
            onKeyDown: function (event) { if (event.key === 'Enter') lookup(service) },
            style: { flex: '1 1 100%' },
          }),
          h30(RT.Btn, { size: 'sm', variant: 'primary', disabled: busy === 'lookup:' + service.id, onClick: function () { lookup(service) }, style: { marginLeft: 'auto' } }, props.t('osint.lookup')),
        ),
      )
    }),
    result ? h30(RT.Modal, {
      title: result.service + ' — ' + props.t('osint.result'),
      onClose: function () { setResult(null) },
      width: 620,
      footer: h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setResult(null) } }, props.t('common.close')),
    }, h30('pre', { className: 'rt-code', style: { maxHeight: 460 } }, JSON.stringify(result.data, null, 2))) : null,
  )
}

/* --------------------------------- reports -------------------------------- */

function completionCount(value) {
  var number = Number(value)
  return Number.isFinite(number) && number > 0 ? number : 0
}

function completionOpenPhases(completion) {
  if (!completion || !Array.isArray(completion.openPhases)) return []
  return completion.openPhases.filter(function (id) { return typeof id === 'string' && id })
}

RT.components.CompletionCard = function (props) {
  var snapshot = props.snapshot || {}
  var completion = snapshot.completion || {}
  var complete = completion.complete === true
  var canComplete = completion.canComplete === true
  var canSignOff = completion.canSignOff === true
  var finishAllowed = canComplete || canSignOff
  var openPhases = completionOpenPhases(completion)
  var findings = completionCount(completion.findings)
  var verified = completionCount(completion.verifiedFindings)
  var evidenceCount = completionCount(completion.evidenceCount)
  var evidenceBytes = completionCount(completion.evidenceBytes)
  var busyHook = RT.React.useState(false)
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var noteHook = RT.React.useState(null)
  var note = noteHook[0]
  var setNote = noteHook[1]

  function finish() {
    if (busy || complete || !finishAllowed) return
    setBusy(true)
    setNote(null)
    var formats = ['md', 'html', 'pdf', 'docx', 'json']
    Promise.resolve(props.act('signOff', { requiredFormats: formats })).then(function (signed) {
      var signedValue = signed && signed.result ? signed.result : null
      if (signedValue && signedValue.ok === false) throw new Error(signedValue.error || signedValue.message || 'Report sign-off failed.')
      return props.act('completeEngagement', { formats: formats })
    }).then(function (response) {
      var value = response && response.result ? response.result : null
      setBusy(false)
      setNote({ kind: 'ok', text: value && value.message ? String(value.message) : props.t('completion.success') })
      if (typeof props.onReload === 'function') props.onReload()
    }).catch(function (error) {
      setBusy(false)
      setNote({ kind: 'error', text: String(error && error.message ? error.message : error) })
    })
  }

  return h30('div', {
    className: 'rt-item rt-col',
    'data-rt-completion': complete ? 'final' : 'draft',
    'aria-busy': busy ? 'true' : 'false',
  },
    h30('div', { className: 'rt-row' },
      h30('strong', null, props.t('completion.title')),
      h30(RT.Badge, { tone: complete ? 'default' : 'neutral' }, props.t(complete ? 'completion.final' : 'completion.draft')),
    ),
    h30('div', { className: 'rt-row', style: { gap: 6 } },
      h30('span', { className: 'rt-chip' }, props.t('completion.findings') + ': ' + findings),
      h30('span', { className: 'rt-chip' }, props.t('completion.verifiedFindings') + ': ' + verified),
      h30('span', { className: 'rt-chip' }, props.t('completion.evidence') + ': ' + evidenceCount),
      evidenceBytes ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, RT.fmt.bytes(evidenceBytes)) : null,
    ),
    h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } },
      openPhases.length
        ? props.t('completion.openPhases') + ': ' + openPhases.map(function (id) { return props.t('phase.' + id) }).join(', ')
        : props.t('completion.allClosed'),
    ),
    openPhases.length ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5, lineHeight: 1.4 } }, props.t('completion.closeHint')) : null,
    h30('div', { className: 'rt-row' },
      h30(RT.Btn, {
        size: 'sm',
        variant: complete ? 'default' : 'primary',
        disabled: busy || complete || !finishAllowed,
        onClick: finish,
        title: props.t('completion.finish'),
      }, busy ? props.t('completion.finishing') : props.t('completion.finish')),
      complete ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('completion.alreadyComplete')) : null,
      !complete && !finishAllowed ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('completion.finishBlocked')) : null,
    ),
    h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('completion.finishHint')),
    note ? h30('div', {
      className: 'rt-banner ' + (note.kind === 'error' ? 'error' : 'safe'),
      role: note.kind === 'error' ? 'alert' : 'status',
    }, note.text) : null,
  )
}

RT.components.ReportPanel = function (props) {
  var s = props.snapshot || {}
  var report = s.report || {}
  var engagement = s.engagement || {}
  var scope = engagement.scope || {}
  var completion = s.completion || {}
  var coverage = s.coverage || {}
  var assessment = coverage.assessment || {}
  var evidence = s.evidence || {}
  var phases = Array.isArray(s.phases) ? s.phases : []
  var nodes = Array.isArray(s.nodes) ? s.nodes : []
  var findings = Array.isArray(s.findings)
    ? s.findings
    : nodes.filter(function (node) { return node && node.type === 'finding' })
  var reportFinal = report.final === true
  var reportDraft = report.draft === true
  var reportTone = reportFinal ? 'default' : 'neutral'
  /* A completed engagement already owns its final report set. Regeneration is
     locked, but generation stays visible and explains the lock; exports and
     downloads remain available. */
  var engagementComplete = engagement.status === 'completed' || completion.complete === true
  var finalReady = reportFinal || engagementComplete
  /* The completion card owns the single primary CTA while Finish is available;
     report generation then stays a secondary draft action. */
  var finishOwnsPrimary = !finalReady && completion.canComplete === true
  var hasEngagement = Boolean(engagement.id || engagement.name || engagement.status || report.lastId || phases.length > 0)
  var latestHref = report.lastId
    ? '/dsh-redteam/report?sessionId=' + encodeURIComponent(props.sessionId) + '&id=' + encodeURIComponent(report.lastId)
    : ''
  var formatHook = RT.React.useState(report.lastFormat || 'md')
  var format = formatHook[0]
  var setFormat = formatHook[1]
  var listHook = RT.React.useState([])
  var list = listHook[0]
  var setList = listHook[1]
  var reportFiles = Array.isArray(report.files) ? report.files : []
  var busyHook = RT.React.useState('')
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var noteHook = RT.React.useState(null)
  var note = noteHook[0]
  var setNote = noteHook[1]
  var buildHook = RT.React.useState(null)
  var buildInfo = buildHook[0]
  var setBuildInfo = buildHook[1]

  function num(value, fallback) {
    var parsed = Number(value)
    return isFinite(parsed) ? parsed : (fallback || 0)
  }

  function severityColor(severity) {
    return typeof RT.severityVar === 'function' ? RT.severityVar(severity) : 'currentColor'
  }

  function typeColor(type) {
    return typeof RT.typeVar === 'function' ? RT.typeVar(type) : 'currentColor'
  }

  function saveHref(href) {
    if (!href || typeof document === 'undefined' || typeof document.createElement !== 'function') return
    try {
      var anchor = document.createElement('a')
      anchor.href = href
      anchor.download = ''
      anchor.rel = 'noopener noreferrer'
      if (typeof anchor.click === 'function') anchor.click()
    } catch (error) {
      /* the visible download link stays available */
    }
  }

  function loadList() {
    if (!RT.api) return
    RT.api('/dsh-redteam/report?sessionId=' + encodeURIComponent(props.sessionId))
      .then(function (result) { setList((result && result.reports) || []) })
      .catch(function () { setList([]) })
  }
  RT.React.useEffect(function () { loadList() }, [report.lastId])
  RT.React.useEffect(function () {
    if (!RT.api) return
    RT.api('/dsh-redteam/health').then(function (health) {
      if (health && health.build) setBuildInfo(health.build)
      else if (health && health.version) setBuildInfo({ version: health.version, revision: health.revision })
    }).catch(function () {})
  }, [])

  function fail(error) {
    setBusy('')
    setNote({ kind: 'error', text: String(error && error.message ? error.message : error) })
  }

  function generate() {
    if (busy || finalReady) return
    setBusy('report')
    setNote(null)
    props.act('generateReport', { format: format, lang: props.lang }).then(function (response) {
      setBusy('')
      var value = response ? response.result : null
      if (value && value.build) setBuildInfo(value.build)
      setNote({ kind: 'ok', text: value && value.file ? props.t('toast.reportReady') + ': ' + value.file : props.t('toast.reportReady') })
      loadList()
    }).catch(fail)
  }

  function exportBundle() {
    if (busy) return
    setBusy('bundle')
    setNote(null)
    props.act('exportBundle', {}).then(function (response) {
      setBusy('')
      var value = response ? response.result : null
      var text = value && value.file ? props.t('toast.bundleReady') + ': ' + value.file : props.t('toast.bundleReady')
      if (value && value.entries) text += ' · ' + value.entries + ' files · ' + RT.fmt.bytes(value.bytes)
      setNote({ kind: 'ok', text: text })
    }).catch(fail)
  }

  function exportSarif() {
    if (busy) return
    setBusy('sarif')
    setNote(null)
    props.act('sarifExport', {}).then(function (response) {
      setBusy('')
      var value = response ? response.result : null
      var text = props.t('report.sarifDone')
      if (value && value.count !== undefined) text += ' · ' + value.count + ' ' + props.t('findings.title')
      if (value && value.file) text += ' · ' + value.file
      if (value && value.bytes) text += ' · ' + RT.fmt.bytes(value.bytes)
      setNote({ kind: 'ok', text: text })
    }).catch(fail)
  }

  function exportEvidence() {
    if (busy) return
    setBusy('evidence')
    setNote(null)
    var href = '/dsh-redteam/evidence/package?sessionId=' + encodeURIComponent(props.sessionId)
    props.act('evidencePackage').then(function (response) {
      setBusy('')
      var value = response ? response.result : null
      var text = props.t('report.evidenceReady')
      if (value && value.count !== undefined) text += ' · ' + value.count + ' ' + props.t('phase.evidenceShort')
      if (value && value.bytes) text += ' · ' + RT.fmt.bytes(value.bytes)
      setNote({ kind: 'ok', text: text })
      saveHref(href)
    }).catch(fail)
  }

  /* ----------------------------- snapshot data ---------------------------- */
  var targets = Array.isArray(scope.targets) ? scope.targets : []
  var domains = Array.isArray(scope.domains) ? scope.domains : []
  var cidrs = Array.isArray(scope.cidrs) ? scope.cidrs : []
  var exclusions = Array.isArray(scope.exclusions) ? scope.exclusions : []
  var build = buildInfo || report.build || null
  var buildText = build
    ? [build.version ? 'v' + build.version : '', build.revision || '', build.digest ? String(build.digest).slice(0, 8) : ''].filter(Boolean).join(' · ')
    : props.t('report.noBuild')
  var reportDate = report.lastAt || engagement.finishedAt || report.generatedAt || null

  var sevOrder = ['critical', 'high', 'medium', 'low', 'info']
  var sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  findings.forEach(function (finding) {
    var severity = RT.fmt.severity(finding)
    sevCounts[severity] = (sevCounts[severity] || 0) + 1
  })
  var sevMax = 1
  sevOrder.forEach(function (severity) { if (sevCounts[severity] > sevMax) sevMax = sevCounts[severity] })
  var statusKeys = ['unverified', 'verified', 'exploited', 'reported']
  var statusCounts = {}
  statusKeys.forEach(function (key) { statusCounts[key] = 0 })
  findings.forEach(function (finding) {
    var status = String((finding && finding.status) || 'unverified')
    if (statusCounts[status] === undefined) statusCounts[status] = 0
    statusCounts[status] += 1
  })
  var verifiedCount = statusCounts.verified + statusCounts.exploited
  var evidenceCount = num(evidence.count, num(completion.evidenceCount, Array.isArray(evidence.items) ? evidence.items.length : 0))
  var evidenceBytes = num(evidence.bytes, num(completion.evidenceBytes, 0))
  var coveragePercent = Math.max(0, Math.min(100, num(coverage.percent, 0)))
  var coverageScore = Math.max(0, Math.min(100, num(assessment.score, coveragePercent)))
  var wstgCount = Array.isArray(coverage.testedWstg) ? coverage.testedWstg.length : num(assessment.wstg, 0)
  var assetCount = num(assessment.assets, Array.isArray(s.assets) ? s.assets.length : 0)
  var webAssetCount = num(assessment.webAssets, 0)
  var apiEndpointCount = num(assessment.apiEndpoints, Array.isArray(s.api && s.api.endpoints) ? s.api.endpoints.length : 0)

  /* ------------------------------- topology -------------------------------- */
  var topo = null
  try {
    if (RT.topologyModel && typeof RT.topologyModel.build === 'function' && typeof RT.topologyModel.layout === 'function') {
      var model = RT.topologyModel.build(s)
      if (model) {
        var laid = RT.topologyModel.layout(model, { gap: 16 })
        if (laid && Array.isArray(laid.nodes) && laid.nodes.length) topo = laid
      }
    }
  } catch (error) {
    topo = null
  }
  var topoNodes = topo ? topo.nodes.slice(0, 70) : []
  var topoEdges = topo ? (topo.edges || []).slice(0, 140) : []

  function escapeXml(value) {
    return String(value === undefined || value === null ? '' : value).replace(/[&<>"']/g, function (char) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]
    })
  }

  function topoFill(node) {
    if (node.type === 'finding') return severityColor(node.severity || 'info')
    if (node.type === 'engagement') return 'currentColor'
    return typeColor(node.type || 'fact')
  }

  function topoThumb() {
    if (!topo) {
      return h30('div', { className: 'rt-report-topo-empty' }, props.t('report.topologyEmpty'))
    }
    var width = Math.max(1, num(topo.bounds && topo.bounds.width, 640))
    var height = Math.max(1, num(topo.bounds && topo.bounds.height, 360))
    var children = []
    topoEdges.forEach(function (edge, index) {
      if (!edge || !edge.d) return
      children.push(h30('path', { key: 'e' + index, d: edge.d, fill: 'none', stroke: 'currentColor', strokeOpacity: 0.28, strokeWidth: 2 }))
    })
    ;(topo.clusters || []).forEach(function (cluster, index) {
      children.push(h30('rect', {
        key: 'c' + index,
        x: cluster.x, y: cluster.y, width: cluster.w, height: cluster.h, rx: 10,
        fill: 'none', stroke: 'currentColor', strokeOpacity: 0.18, strokeDasharray: '4 4',
      }))
    })
    topoNodes.forEach(function (node, index) {
      children.push(h30('rect', {
        key: 'n' + index,
        x: node.x, y: node.y, width: node.w, height: node.h, rx: 5,
        fill: topoFill(node), fillOpacity: 0.9,
      }))
    })
    return h30('svg', {
      viewBox: '0 0 ' + width + ' ' + height,
      role: 'img',
      'aria-label': props.t('report.topology'),
      preserveAspectRatio: 'xMidYMid meet',
      style: { color: 'var(--dsw-alias-label-secondary,#9aa0aa)' },
    }, children)
  }

  function topologySvgString() {
    if (!topo) return ''
    var width = Math.max(1, num(topo.bounds && topo.bounds.width, 640))
    var height = Math.max(1, num(topo.bounds && topo.bounds.height, 360))
    var parts = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + width + ' ' + height + '" width="' + width + '" height="' + height + '" role="img">']
    parts.push('<rect width="100%" height="100%" fill="rgb(22,24,29)"/>')
    topoEdges.forEach(function (edge) {
      if (!edge || !edge.d) return
      parts.push('<path d="' + escapeXml(edge.d) + '" fill="none" stroke="rgb(91,100,114)" stroke-opacity=".5" stroke-width="2"/>')
    })
    ;(topo.clusters || []).forEach(function (cluster) {
      parts.push('<rect x="' + num(cluster.x) + '" y="' + num(cluster.y) + '" width="' + num(cluster.w) + '" height="' + num(cluster.h) + '" rx="10" fill="none" stroke="rgb(58,63,72)" stroke-dasharray="4 4"/>')
    })
    topoNodes.forEach(function (node) {
      var fill = node.type === 'finding'
        ? (node.severity === 'critical' ? 'rgb(229,72,77)' : node.severity === 'high' ? 'rgb(224,122,54)' : node.severity === 'medium' ? 'rgb(212,160,23)' : node.severity === 'low' ? 'rgb(59,130,196)' : 'rgb(138,143,152)')
        : 'rgb(107,114,128)'
      parts.push('<rect x="' + num(node.x) + '" y="' + num(node.y) + '" width="' + num(node.w) + '" height="' + num(node.h) + '" rx="5" fill="' + fill + '" fill-opacity=".9"/>')
    })
    parts.push('</svg>')
    return parts.join('')
  }

  function downloadTopology() {
    if (!topo) return
    try {
      saveHref('data:image/svg+xml;charset=utf-8,' + encodeURIComponent(topologySvgString()))
    } catch (error) {
      /* the thumbnail stays visible */
    }
  }

  /* -------------------------------- formats -------------------------------- */
  var formats = ['md', 'html', 'pdf', 'docx', 'json', 'slides']
  function fileFor(name) {
    for (var index = 0; index < reportFiles.length; index += 1) {
      if (String(reportFiles[index].format || '').toLowerCase() === name) return reportFiles[index]
    }
    return null
  }
  function generatedFormats() {
    return Array.isArray(report.formats) ? report.formats.map(function (item) { return String(item).toLowerCase() }) : []
  }
  function formatState(name) {
    if (fileFor(name) || generatedFormats().indexOf(name) >= 0) return 'ready'
    if (finalReady) return 'locked'
    return 'pending'
  }

  var formatsEl = formats.map(function (name) {
    var file = fileFor(name)
    var state = formatState(name)
    return h30('button', {
      key: name,
      type: 'button',
      className: 'rt-report-format',
      'data-format': name,
      'data-status': state,
      'data-selected': format === name ? 'true' : 'false',
      disabled: finalReady,
      title: finalReady ? props.t('report.finalReadyHint') : props.t('report.format') + ' ' + name.toUpperCase(),
      onClick: function () { if (!finalReady) setFormat(name) },
    },
      h30('span', { className: 'rt-report-format-name' }, name.toUpperCase()),
      h30('span', { className: 'rt-report-format-state' }, state === 'ready'
        ? props.t('report.formatReady')
        : state === 'locked' ? props.t('report.formatLocked') : props.t('report.formatPending')),
      h30('span', { className: 'rt-report-format-size' }, file ? RT.fmt.bytes(file.bytes || 0) : props.t('report.formatSize') + ': —'),
    )
  })

  /* -------------------------------- readiness ------------------------------- */
  var openPhases = Array.isArray(completion.openNonReportingPhases) ? completion.openNonReportingPhases : (Array.isArray(completion.openPhases) ? completion.openPhases : [])
  var checks = [
    { key: 'report.checkPhases', ok: openPhases.length === 0, detail: openPhases.length ? openPhases.map(function (id) { return props.t('phase.' + id) }).join(', ') : '' },
    { key: 'report.checkFindings', ok: findings.length === 0 || verifiedCount >= findings.length, detail: verifiedCount + '/' + findings.length },
    { key: 'report.checkEvidence', ok: evidenceCount > 0, detail: String(evidenceCount) },
    { key: 'report.checkReport', ok: Boolean(report.lastId) || finalReady, detail: report.lastId ? String(report.lastId) : '' },
    { key: 'report.checkSignoff', ok: engagementComplete, detail: engagement.status || '' },
  ]
  var signedOff = engagementComplete && reportFinal
  var ready = signedOff || checks.every(function (check) { return check.ok })
  var checksEl = checks.map(function (check) {
    return h30('div', { key: check.key, className: 'rt-report-check', 'data-ok': check.ok ? 'true' : 'false', 'data-check': check.key },
      h30('span', { className: 'rt-report-check-icon' }, h30(RT.Icon, { name: check.ok ? 'check' : 'chevron', size: 11 })),
      h30('span', { title: check.detail || props.t(check.key) }, props.t(check.key)),
      check.detail ? h30('span', { className: 'rt-spacer' }) : null,
      check.detail ? h30('span', { className: 'rt-dim', style: { fontSize: 10.5, marginLeft: 'auto' } }, check.detail) : null,
    )
  })

  /* ------------------------------- action bar ------------------------------- */
  var busyFormat = format.toUpperCase()
  var generateBlocked = !hasEngagement
    ? props.t('report.needEngagement')
    : finalReady
      ? props.t('report.finalReadyHint')
      : busy
        ? props.t('report.generatingHint', { format: busyFormat })
        : ''
  var generateTitle = generateBlocked || props.t('report.generateHint')
  var actionBar = h30('div', {
    className: 'rt-report-actions',
    'data-rt-report': 'actionbar',
    role: 'group',
    'aria-label': props.t('report.actions'),
    'aria-busy': busy ? 'true' : 'false',
  },
    h30('strong', { style: { fontSize: 12 } }, props.t('report.title')),
    reportFinal || reportDraft
      ? h30(RT.Badge, { tone: reportTone, title: props.t('completion.status') }, props.t(reportFinal ? 'completion.final' : 'completion.draft'))
      : null,
    h30('span', { className: 'rt-spacer' }),
    h30(RT.Toggle, {
      label: props.t('report.format'),
      value: format,
      options: formats.map(function (item) { return { value: item, label: item.toUpperCase() } }),
      onChange: finalReady ? undefined : setFormat,
    }),
    h30(RT.Btn, {
      size: 'sm',
      variant: finalReady ? 'ghost' : (finishOwnsPrimary ? 'default' : 'primary'),
      disabled: Boolean(generateBlocked),
      title: generateTitle,
      ariaLabel: props.t(finalReady ? 'report.finalReady' : 'report.generate'),
      'data-rt-report': 'generate',
      onClick: generate,
    }, busy === 'report' ? props.t('report.generating') : props.t('report.generate')),
    finalReady
      ? h30('span', {
        className: 'rt-report-badge warn',
        'data-rt-report': 'locked',
        title: props.t('report.finalReadyHint'),
      }, h30(RT.Icon, { name: 'check', size: 11 }), props.t('report.finalReady'))
      : null,
    h30(RT.Btn, {
      size: 'sm', variant: 'ghost', disabled: Boolean(busy),
      title: props.t('report.bundleHint'), ariaLabel: props.t('report.bundle'),
      'data-rt-report': 'bundle', onClick: exportBundle,
    }, busy === 'bundle' ? props.t('report.bundling') : props.t('report.bundle')),
    h30(RT.Btn, {
      size: 'sm', variant: 'ghost', disabled: Boolean(busy),
      title: props.t('report.sarifHint'), ariaLabel: props.t('report.sarif'),
      'data-rt-report': 'sarif', onClick: exportSarif,
    }, busy === 'sarif' ? props.t('report.generating') : props.t('report.sarif')),
    h30(RT.Btn, {
      size: 'sm', variant: 'ghost', disabled: Boolean(busy),
      title: props.t('report.evidenceHint'), ariaLabel: props.t('report.evidenceExport'),
      'data-rt-report': 'evidence', onClick: exportEvidence,
    }, busy === 'evidence' ? props.t('report.generating') : props.t('report.evidenceExport')),
    h30('span', { className: 'rt-report-reason', 'data-rt-report': 'reason' },
      !hasEngagement
        ? props.t('report.needEngagement')
        : finalReady
          ? props.t('report.finalReadyHint') + ' ' + props.t('report.lockedHint')
          : busy
            ? props.t('report.generatingHint', { format: busyFormat })
            : props.t('report.note')),
    busy
      ? h30('div', { className: 'rt-report-progress', role: 'status', 'data-rt-report': 'progress' },
        props.t('report.generatingHint', { format: busyFormat }))
      : null,
    note ? h30('div', {
      className: 'rt-banner ' + (note.kind === 'error' ? 'error' : 'safe'),
      role: note.kind === 'error' ? 'alert' : 'status',
      'data-rt-report': 'note',
      style: { flex: '1 1 100%' },
    }, note.text) : null,
  )

  /* -------------------------------- render --------------------------------- */
  return h30('div', { className: 'rt-pane', 'data-rt-report': 'dashboard' },
    actionBar,
    finalReady ? h30('div', {
      className: 'rt-banner safe',
      role: 'status',
      'data-rt-report': 'final-ready',
      style: { margin: '0 10px 8px', display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' },
    },
      h30(RT.Icon, { name: 'check', size: 16 }),
      h30('strong', null, props.t('report.finalReady')),
      h30('span', { className: 'rt-dim', style: { fontSize: 11.5, flex: '1 1 170px', minWidth: 0 } }, props.t('report.finalReadyHint')),
      latestHref ? h30('a', {
        className: 'rt-btn sm primary',
        href: latestHref,
        download: true,
        style: { marginLeft: 'auto' },
        title: props.t('report.downloadLatest'),
        'data-rt-report': 'download-latest',
      }, h30(RT.Icon, { name: 'download', size: 14 }), props.t('report.downloadLatest')) : null,
    ) : null,
    h30('div', { className: 'rt-report-dash' },
      h30('div', { className: 'rt-report-card', 'data-rt-report': 'summary' },
        h30('div', { className: 'rt-report-card-head' },
          h30('span', { className: 'rt-report-card-title' }, props.t('report.snapshot')),
          h30('span', { className: 'rt-spacer' }),
          h30('span', { className: 'rt-report-badge ' + (engagementComplete ? 'ok' : 'warn') }, engagement.status || props.t('common.unknown')),
        ),
        h30('dl', { className: 'rt-report-kv' },
          h30('dt', null, props.t('report.engagementId')),
          h30('dd', { title: (engagement.name || '') + ' · ' + (engagement.id || '') }, engagement.name || engagement.id || '—'),
          h30('dt', null, props.t('report.client')),
          h30('dd', null, engagement.client || '—'),
          h30('dt', null, props.t('report.mode')),
          h30('dd', null, String(engagement.mode || 'safe').toUpperCase()),
          h30('dt', null, props.t('report.scope')),
          h30('dd', { className: 'wrap', title: targets.concat(domains, cidrs).join(', ') },
            props.t('report.scopeSummary', { targets: targets.length, domains: domains.length, cidrs: cidrs.length })
            + (exclusions.length ? ' · ' + props.t('report.exclusions', { n: exclusions.length }) : '')),
          h30('dt', null, props.t('report.build')),
          h30('dd', { className: 'wrap', title: buildText }, buildText),
          h30('dt', null, props.t('report.reportDate')),
          h30('dd', null, reportDate ? RT.fmt.time(reportDate) : '—'),
        ),
      ),
      h30('div', { className: 'rt-report-grid2' },
        h30('div', { className: 'rt-report-card', 'data-rt-report': 'severity' },
          h30('div', { className: 'rt-report-card-head' },
            h30('span', { className: 'rt-report-card-title' }, props.t('report.severity')),
            h30('span', { className: 'rt-spacer' }),
            h30('span', { className: 'rt-dim', style: { fontSize: 10.5 } }, props.t('report.findingsTotal', { n: findings.length })),
          ),
          h30('div', { className: 'rt-report-sev' },
            sevOrder.map(function (severity) {
              var count = sevCounts[severity] || 0
              return h30('div', { key: severity, className: 'rt-report-sev-row', 'data-severity': severity },
                h30('span', { className: 'rt-report-sev-label' }, props.t('severity.' + severity)),
                h30('span', { className: 'rt-report-sev-track' },
                  h30('span', {
                    className: 'rt-report-sev-fill',
                    style: { width: Math.round((count / sevMax) * 100) + '%', background: severityColor(severity) },
                  })),
                h30('span', { className: 'rt-report-sev-num' }, String(count)),
              )
            })),
          h30('div', { className: 'rt-report-dims' },
            statusKeys.map(function (key) {
              return h30('span', { key: key, className: 'rt-report-stat' },
                h30('strong', null, String(statusCounts[key] || 0)),
                h30('span', null, props.t('report.' + key)))
            })),
        ),
        h30('div', { className: 'rt-report-card', 'data-rt-report': 'coverage' },
          h30('div', { className: 'rt-report-card-head' },
            h30('span', { className: 'rt-report-card-title' }, props.t('report.coverage')),
            h30('span', { className: 'rt-spacer' }),
            h30('span', { className: 'rt-report-badge ' + (coveragePercent >= 60 ? 'ok' : 'warn') }, coveragePercent + '%'),
          ),
          h30('div', { className: 'rt-progress-row' },
            typeof RT.Progress === 'function'
              ? h30(RT.Progress, { value: coveragePercent, title: props.t('report.coverage') + ' ' + coveragePercent + '%' })
              : h30('div', { className: 'rt-progress', role: 'progressbar', 'aria-valuenow': coveragePercent },
                h30('span', { style: { width: coveragePercent + '%' } })),
            h30('span', { className: 'rt-progress-value' }, coveragePercent + '%')),
          h30('div', { className: 'rt-report-dims' },
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, String(coverageScore)), h30('span', null, props.t('report.coverageScore'))),
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, String(wstgCount)), h30('span', null, props.t('report.testedWstg'))),
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, String(evidenceCount)), h30('span', null, props.t('report.evidenceCount'))),
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, RT.fmt.bytes(evidenceBytes)), h30('span', null, props.t('report.evidenceSize'))),
          ),
          h30('div', { className: 'rt-report-dims' },
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, String(assetCount)), h30('span', null, props.t('report.assets'))),
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, String(webAssetCount)), h30('span', null, props.t('report.webAssets'))),
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, String(apiEndpointCount)), h30('span', null, props.t('report.apiEndpoints'))),
          ),
        ),
      ),
      h30('div', { className: 'rt-report-card', 'data-rt-report': 'topology' },
        h30('div', { className: 'rt-report-card-head' },
          h30('span', { className: 'rt-report-card-title' }, props.t('report.topology')),
          h30('span', { className: 'rt-spacer' }),
          topo ? h30('span', { className: 'rt-dim', style: { fontSize: 10.5 } },
            props.t('report.topologyNodes', { n: topoNodes.length })
            + ' · ' + props.t('report.topologyEdges', { n: topoEdges.length })) : null,
          topo ? h30(RT.Btn, {
            size: 'sm', variant: 'ghost', onClick: downloadTopology,
            title: props.t('report.downloadSvg'), ariaLabel: props.t('report.downloadSvg'),
            'data-rt-report': 'topology-download',
          }, h30(RT.Icon, { name: 'download', size: 13 }), props.t('report.downloadSvg')) : null,
        ),
        h30('div', { className: 'rt-report-topo' }, topoThumb()),
      ),
      h30('div', { className: 'rt-report-card', 'data-rt-report': 'formats' },
        h30('div', { className: 'rt-report-card-head' },
          h30('span', { className: 'rt-report-card-title' }, props.t('report.formatsTitle')),
          h30('span', { className: 'rt-spacer' }),
          h30('span', { className: 'rt-dim', style: { fontSize: 10.5 } }, props.t('report.history')),
        ),
        h30('div', { className: 'rt-report-format-grid' }, formatsEl),
      ),
      h30('div', { className: 'rt-report-card', 'data-rt-report': 'readiness' },
        h30('div', { className: 'rt-report-card-head' },
          h30('span', { className: 'rt-report-card-title' }, props.t('report.readiness')),
          h30('span', { className: 'rt-spacer' }),
          h30('span', { className: 'rt-report-badge ' + (ready ? 'ok' : 'warn') },
            props.t(signedOff ? 'report.signedOff' : ready ? 'report.ready' : 'report.notReady')),
        ),
        h30('div', { style: { display: 'flex', flexDirection: 'column', gap: 3 } }, checksEl),
        h30('div', { className: 'rt-dim', style: { fontSize: 10.5, lineHeight: 1.4 } },
          engagementComplete && reportFinal
            ? props.t('report.signedOff') + ' · ' + props.t('report.signedOffHint')
            : props.t('report.readinessHint')),
      ),
      h30('div', { className: 'rt-section', style: { padding: 0 } },
        h30(RT.components.CompletionCard, {
          snapshot: s,
          lang: props.lang,
          t: props.t,
          act: props.act,
          onReload: props.onReload,
        }),
      ),
      h30('div', { className: 'rt-section', style: { padding: 0 } },
        h30('h2', { className: 'rt-section-title' }, props.t('report.history')),
        h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('report.bundleHint')),
        report.lastAt ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 8 } }, props.t('report.generatedAt') + ': ' + RT.fmt.time(report.lastAt), report.lastFormat ? ' · ' + report.lastFormat : '') : null,
        reportFinal && Array.isArray(report.formats) && report.formats.length
          ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 4 } }, props.t('completion.finalReport') + ' · ' + props.t('completion.formats') + ': ' + report.formats.join(' · '))
          : null,
        list.length === 0 && reportFiles.length === 0 ? h30(RT.Empty, {
          title: props.t('report.empty'),
          icon: 'file',
          hint: props.t(finalReady ? 'report.emptyFinalHint' : 'report.emptyHint'),
        }) : h30('div', { className: 'rt-list', 'data-rt-report': 'files' }, (list.length ? list : reportFiles).map(function (item) {
          var href = '/dsh-redteam/report?sessionId=' + encodeURIComponent(props.sessionId) + '&id=' + encodeURIComponent(item.id)
          var current = report.lastId === item.id
          var badgeKey = current ? (reportFinal ? 'completion.final' : (reportDraft ? 'completion.draft' : null)) : null
          return h30('div', { key: item.id, className: 'rt-item' },
            h30('div', { className: 'rt-row' },
              h30('strong', { className: 'rt-mono' }, item.format ? item.format.toUpperCase() : 'FILE'),
              badgeKey ? h30(RT.Badge, { tone: reportFinal ? 'default' : 'neutral' }, props.t(badgeKey)) : null,
              h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, (item.file || '').split('/').pop()),
              h30('span', { className: 'rt-spacer' }),
              h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, RT.fmt.bytes(item.bytes || 0)),
              h30('a', { className: 'rt-btn sm', href: href, download: true }, h30(RT.Icon, { name: 'download' }), props.t('report.download')),
            ),
            h30('div', { className: 'rt-mono rt-dim', style: { fontSize: 11.5, marginTop: 2, wordBreak: 'break-all' } }, item.file || item.id),
            h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 2 } }, RT.fmt.time(item.generatedAt || report.lastAt)),
          )
        })),
      ),
    ),
  )
}

/* ---------------------------------- audit --------------------------------- */

function wordlistAuditText(value) {
  if (value === null || value === undefined) return ''
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  try { return JSON.stringify(value, null, 2) } catch (e) { return String(value) }
}

function rtAuditFirst(record, keys) {
  for (var index = 0; index < keys.length; index += 1) {
    var key = keys[index]
    var value = record ? record[key] : undefined
    if (value !== undefined && value !== null && value !== '') return value
  }
  var meta = record && record.meta && typeof record.meta === 'object' ? record.meta : null
  if (meta) {
    for (var inner = 0; inner < keys.length; inner += 1) {
      var nested = meta[keys[inner]]
      if (nested !== undefined && nested !== null && nested !== '') return nested
    }
  }
  return ''
}

/** One stable row per audit entry, independent of the host's extra fields. */
function rtAuditRow(record, index) {
  var item = record && typeof record === 'object' && !Array.isArray(record) ? record : { detail: record }
  var ts = String(item.ts || item.at || item.time || '')
  return {
    key: String(item.id || index) + ':' + ts,
    ts: ts,
    stamp: Date.parse(ts) || 0,
    actor: String(item.actor || item.user || item.by || 'system'),
    type: String(item.type || item.event || 'event'),
    phase: String(item.phase || ''),
    action: String(rtAuditFirst(item, ['action', 'operation', 'tool', 'command', 'step', 'gate']) || item.type || 'event'),
    target: String(rtAuditFirst(item, ['target', 'asset', 'host', 'url', 'path', 'scope']) || ''),
    detail: wordlistAuditText(item.detail !== undefined ? item.detail : item.message),
    evidence: String(rtAuditFirst(item, ['evidence', 'evidenceId', 'runId', 'toolRunId', 'approvalId', 'reportId']) || ''),
    raw: item,
  }
}

var RT_AUDIT_COLUMNS = ['timestamp', 'actor', 'type', 'phase', 'action', 'target', 'detail', 'evidence']

function rtAuditCell(value) {
  var text = value === null || value === undefined ? '' : String(value)
  return /[",\n\r]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text
}

/** Download a generated audit export; returns false when the DOM is missing. */
function rtAuditDownload(fileName, mime, text) {
  if (typeof document === 'undefined' || typeof Blob === 'undefined') return false
  try {
    var blob = new Blob([text], { type: mime })
    var anchor = document.createElement('a')
    anchor.href = URL.createObjectURL(blob)
    anchor.download = fileName
    anchor.rel = 'noopener noreferrer'
    if (typeof anchor.click === 'function') anchor.click()
    return true
  } catch (failure) {
    return false
  }
}

/** Serialise every entry (not just the visible rows) with stable columns. */
function rtAuditExportText(rows, format) {
  if (format === 'csv') {
    var lines = [RT_AUDIT_COLUMNS.join(',')]
    rows.forEach(function (row) {
      lines.push([
        row.ts, row.actor, row.type, row.phase, row.action, row.target, row.detail, row.evidence,
      ].map(rtAuditCell).join(','))
    })
    return lines.join('\r\n')
  }
  return JSON.stringify({
    exportedAt: new Date().toISOString(),
    count: rows.length,
    columns: RT_AUDIT_COLUMNS,
    entries: rows.map(function (row) {
      return {
        timestamp: row.ts,
        actor: row.actor,
        type: row.type,
        phase: row.phase,
        action: row.action,
        target: row.target,
        detail: row.detail,
        evidence: row.evidence,
        record: row.raw,
      }
    }),
  }, null, 2)
}

RT.components.Audit = function (props) {
  function t(key, vars) { return t30(props.lang, key, vars) }
  var lang = props.lang
  var snapshot = props.snapshot || {}
  var useState = RT.React && typeof RT.React.useState === 'function'
    ? RT.React.useState
    : function (initial) { return [initial, function () { /* static render */ }] }
  var source = Array.isArray(snapshot.audit) ? snapshot.audit : []
  var all = source.map(rtAuditRow).sort(function (left, right) { return right.stamp - left.stamp })
  var searchHook = useState('')
  var search = searchHook[0]
  var setSearch = searchHook[1]
  var typeHook = useState('all')
  var typeFilter = typeHook[0]
  var setTypeFilter = typeHook[1]
  var groupHook = useState('phase')
  var groupBy = groupHook[0]
  var setGroupBy = groupHook[1]
  var closedHook = useState(null)
  var closed = closedHook[0]
  var setClosed = closedHook[1]
  var noteHook = useState('')
  var note = noteHook[0]
  var setNote = noteHook[1]

  var types = []
  all.forEach(function (row) { if (types.indexOf(row.type) < 0) types.push(row.type) })
  types.sort()
  var query = search.trim().toLowerCase()
  var filtered = all.filter(function (row) {
    if (typeFilter !== 'all' && row.type !== typeFilter) return false
    if (!query) return true
    return [row.actor, row.type, row.phase, row.action, row.target, row.detail, row.evidence].join(' ').toLowerCase().indexOf(query) >= 0
  })
  var filteredKeys = filtered.map(function (row) { return row.key }).join('|')
  var closedGroups = closed || {}

  function resetFilters() {
    setSearch('')
    setTypeFilter('all')
    setGroupBy('phase')
    setClosed(null)
  }

  function toggleGroup(key) {
    var next = Object.assign({}, closedGroups)
    next[key] = !next[key]
    setClosed(next)
  }

  function download(format) {
    if (all.length === 0) {
      setNote(t('audit.exportEmpty'))
      return
    }
    var stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z')
    var ok = rtAuditDownload('redteam-audit-' + stamp + '.' + format, format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json;charset=utf-8', rtAuditExportText(all, format))
    setNote(ok ? '' : t('audit.exportEmpty'))
  }

  function field(label, value) {
    if (value === undefined || value === null || value === '') return null
    return h30('div', { className: 'rt-audit-field', key: 'f-' + label },
      h30('span', null, label),
      h30('span', null, String(value)),
    )
  }

  function entryRow(row) {
    var fields = [
      field(t('audit.time'), row.ts),
      field(t('audit.actor'), row.actor),
      field(t('audit.type'), row.type),
      field(t('audit.phase'), row.phase ? t('phase.' + row.phase) : ''),
      field(t('audit.action'), row.action),
      field(t('audit.target'), row.target),
      field(t('audit.evidence'), row.evidence),
    ].filter(Boolean)
    var structured = row.detail && /^[\[{]/.test(row.detail.trim())
    return h30('details', { className: 'rt-audit-entry', key: row.key, 'data-rt-audit': 'entry' },
      h30('summary', null,
        h30('span', { className: 'rt-audit-time rt-mono' }, row.ts ? RT.fmt.clock(row.ts) : '—'),
        h30('span', { className: 'rt-chip' }, row.type),
        h30('span', { className: 'rt-dim', style: { fontSize: 11 } }, row.actor),
        h30('span', { className: 'rt-audit-action', title: row.detail || row.action }, row.detail && !structured ? row.detail : row.action),
        h30('span', { className: 'rt-spacer' }),
        h30('span', { className: 'rt-dim', style: { fontSize: 11 } }, t('audit.expand')),
      ),
      h30('div', { className: 'rt-audit-entry-body' },
        fields.length > 0 ? h30('div', { className: 'rt-audit-grid' }, fields) : null,
        row.detail
          ? (structured
            ? h30('pre', { className: 'rt-audit-json' }, row.detail)
            : h30('div', { style: { fontSize: 11.5, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' } }, row.detail))
          : null,
      ),
    )
  }

  function groupKey(row) {
    if (groupBy === 'type') return row.type
    if (groupBy === 'actor') return row.actor
    if (groupBy === 'phase') return row.phase
    return ''
  }

  function groupLabel(key) {
    if (!key) return t('audit.groupBy.none')
    if (groupBy === 'phase') return t('phase.' + key)
    return key
  }

  function renderGroups(rows) {
    if (groupBy === 'none') {
      return h30('div', { className: 'rt-audit-group' }, rows.map(entryRow))
    }
    var buckets = {}
    var order = []
    rows.forEach(function (row) {
      var key = groupKey(row) || '—'
      if (!buckets[key]) { buckets[key] = []; order.push(key) }
      buckets[key].push(row)
    })
    return order.map(function (key) {
      var isClosed = Boolean(closedGroups[key])
      var bodyId = 'rt-audit-group-' + row(key)
      return h30('div', { className: 'rt-audit-group', key: key, 'data-group': key },
        h30('button', {
          type: 'button',
          className: 'rt-audit-group-head',
          'aria-expanded': !isClosed,
          'aria-controls': bodyId,
          title: t(isClosed ? 'activity.expandGroup' : 'activity.collapseGroup'),
          onClick: function () { toggleGroup(key) },
        },
          h30('span', { className: 'rt-activity-state-dot running' }),
          h30('span', null, groupLabel(key === '—' ? '' : key)),
          h30('span', { className: 'rt-activity-group-count' }, String(buckets[key].length)),
          h30('span', { className: 'rt-spacer' }),
          h30('span', { className: 'rt-dim', style: { fontSize: 11, transform: isClosed ? 'none' : 'rotate(90deg)' } }, h30(RT.Icon, { name: 'chevron', size: 11 })),
        ),
        isClosed ? null : h30('div', { id: bodyId }, buckets[key].map(entryRow)),
      )
    })
  }

  function row(value) {
    return String(value).toLowerCase().replace(/[^a-z0-9]+/g, '-')
  }

  var exportBar = h30('div', { className: 'rt-audit-exports', role: 'group', 'aria-label': t('audit.export') },
    h30('span', { className: 'rt-dim', style: { fontSize: 11 } }, t('audit.export')),
    h30(RT.Btn, {
      size: 'sm',
      variant: 'ghost',
      disabled: all.length === 0,
      title: t('audit.exportHint'),
      ariaLabel: t('audit.exportJson'),
      'data-rt-audit': 'export-json',
      onClick: function () { download('json') },
    }, h30(RT.Icon, { name: 'download', size: 12 }), 'JSON'),
    h30(RT.Btn, {
      size: 'sm',
      variant: 'ghost',
      disabled: all.length === 0,
      title: t('audit.exportHint'),
      ariaLabel: t('audit.exportCsv'),
      'data-rt-audit': 'export-csv',
      onClick: function () { download('csv') },
    }, h30(RT.Icon, { name: 'download', size: 12 }), 'CSV'),
  )

  var head = h30('div', { className: 'rt-audit-head' },
    h30('span', { className: 'rt-section-title', style: { margin: 0 } }, t('audit.title')),
    h30('span', { className: 'rt-chip', 'aria-live': 'polite' }, t('audit.entries', { n: all.length })),
    filtered.length !== all.length
      ? h30('span', { className: 'rt-dim', style: { fontSize: 11 } }, t('audit.showing', { visible: filtered.length, total: all.length }))
      : null,
    h30('span', { className: 'rt-spacer' }),
    exportBar,
  )

  if (all.length === 0) {
    return h30('div', { className: 'rt-audit', 'data-rt-audit': 'root' },
      head,
      h30('div', { style: { padding: 10 } }, h30(RT.Empty, {
        title: t('audit.empty'),
        icon: 'book',
        hint: t('audit.emptyHint'),
      })),
      note ? h30('div', { className: 'rt-dim', style: { padding: '0 10px 10px', fontSize: 11.5 }, role: 'status' }, note) : null,
    )
  }

  var toolbar = h30('div', { className: 'rt-audit-toolbar', role: 'group', 'aria-label': t('audit.search') },
    h30(RT.Input, {
      value: search,
      placeholder: t('audit.searchPlaceholder'),
      'aria-label': t('audit.search'),
      title: t('audit.searchHint'),
      onChange: function (event) { setSearch(event.target.value) },
    }),
    h30(RT.Select, {
      value: typeFilter,
      onChange: function (event) { setTypeFilter(event.target.value) },
      'aria-label': t('audit.type'),
      title: t('audit.type'),
    },
      h30('option', { value: 'all' }, t('audit.allTypes') + ' (' + all.length + ')'),
      types.map(function (type) { return h30('option', { key: type, value: type }, type) }),
    ),
    h30(RT.Select, {
      value: groupBy,
      onChange: function (event) { setGroupBy(event.target.value) },
      'aria-label': t('audit.groupBy'),
      title: t('audit.groupBy'),
    },
      h30('option', { value: 'phase' }, t('audit.groupBy.phase')),
      h30('option', { value: 'type' }, t('audit.groupBy.type')),
      h30('option', { value: 'actor' }, t('audit.groupBy.actor')),
      h30('option', { value: 'none' }, t('audit.groupBy.none')),
    ),
    (query || typeFilter !== 'all')
      ? h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: resetFilters, title: t('audit.reset'), ariaLabel: t('audit.reset') }, t('audit.reset'))
      : null,
  )

  var visibleRows = filtered.slice(0, 500)

  return h30('div', { className: 'rt-audit', 'data-rt-audit': 'root', 'data-filtered': filteredKeys ? 'true' : 'false' },
    head,
    toolbar,
    filtered.length === 0
      ? h30('div', { style: { padding: 10 } }, h30(RT.Empty, {
        title: t('audit.noMatch'),
        icon: 'book',
        hint: t('audit.searchHint'),
        action: { label: t('audit.reset'), onClick: resetFilters },
      }))
      : h30('div', { className: 'rt-audit-groups' }, renderGroups(visibleRows)),
    filtered.length > visibleRows.length
      ? h30('div', { className: 'rt-dim', style: { padding: '0 10px 10px', fontSize: 11 } }, t('audit.showing', { visible: visibleRows.length, total: filtered.length }))
      : null,
    note ? h30('div', { className: 'rt-dim', style: { padding: '0 10px 10px', fontSize: 11.5 }, role: 'status' }, note) : null,
  )
}

/* ------------------------------- scope / start ---------------------------- */

RT.components.ScopeDrawer = function (props) {
  var s = props.snapshot || {}
  var engagement = s.engagement || {}
  var started = Boolean(engagement.startedAt)
  var stopped = engagement.status === 'stopped'
  var completed = engagement.status === 'completed'
  var scope = engagement.scope || {}
  var roe = engagement.roe || {}
  var nameHook = RT.React.useState(engagement.name || '')
  var name = nameHook[0]
  var setName = nameHook[1]
  var clientHook = RT.React.useState(engagement.client || '')
  var client = clientHook[0]
  var setClient = clientHook[1]
  var targetsHook = RT.React.useState((scope.targets || []).join('\n'))
  var targets = targetsHook[0]
  var setTargets = targetsHook[1]
  var cidrsHook = RT.React.useState((scope.cidrs || []).join('\n'))
  var cidrs = cidrsHook[0]
  var setCidrs = cidrsHook[1]
  var domainsHook = RT.React.useState((scope.domains || []).join('\n'))
  var domains = domainsHook[0]
  var setDomains = domainsHook[1]
  var exclusionsHook = RT.React.useState((scope.exclusions || []).join('\n'))
  var exclusions = exclusionsHook[0]
  var setExclusions = exclusionsHook[1]
  var contactHook = RT.React.useState(roe.contact || '')
  var contact = contactHook[0]
  var setContact = contactHook[1]
  var notesHook = RT.React.useState(roe.notes || '')
  var notes = notesHook[0]
  var setNotes = notesHook[1]
  var confirmHook = RT.React.useState(false)
  var confirmed = confirmHook[0]
  var setConfirmed = confirmHook[1]
  var errorHook = RT.React.useState('')
  var error = errorHook[0]
  var setError = errorHook[1]
  var busy = Boolean(props.busy)
  var aiPromptHook = RT.React.useState('')
  var aiPrompt = aiPromptHook[0]
  var setAiPrompt = aiPromptHook[1]
  var aiBusyHook = RT.React.useState(false)
  var aiBusy = aiBusyHook[0]
  var setAiBusy = aiBusyHook[1]
  var aiInfoHook = RT.React.useState(null)
  var aiInfo = aiInfoHook[0]
  var setAiInfo = aiInfoHook[1]
  var stopHook = RT.React.useState(false)
  var stopConfirm = stopHook[0]
  var setStopConfirm = stopHook[1]
  var restartHook = RT.React.useState(false)
  var restartConfirm = restartHook[0]
  var setRestartConfirm = restartHook[1]
  var expansion = engagement.scopeExpansion && typeof engagement.scopeExpansion === 'object' ? engagement.scopeExpansion : {}
  var expansionEntries = Array.isArray(expansion.entries) ? expansion.entries : []
  var pendingExpansions = expansionEntries.filter(function (entry) { return entry && entry.status === 'proposed' })
  var appliedExpansions = expansionEntries.filter(function (entry) { return entry && entry.status === 'applied' }).slice(-8).reverse()
  var rejectedExpansions = expansionEntries.filter(function (entry) { return entry && entry.status === 'rejected' }).slice(-5).reverse()
  var resolveHook = RT.React.useState('')
  var resolvingId = resolveHook[0]
  var setResolvingId = resolveHook[1]
  var dirtyHook = RT.React.useState(false)
  var scopeDirty = dirtyHook[0]
  var setScopeDirty = dirtyHook[1]
  var uiRu = String(props.lang || 'en').toLowerCase().indexOf('ru') === 0
  var savingHook = RT.React.useState(false)
  var saving = savingHook[0]
  var setSaving = savingHook[1]
  var startingHook = RT.React.useState(false)
  var starting = startingHook[0]
  var setStarting = startingHook[1]
  var feedbackHook = RT.React.useState(null)
  var feedback = feedbackHook[0]
  var setFeedback = feedbackHook[1]
  var status = String(engagement.status || (started ? 'active' : 'draft'))
  var active = status === 'active' && started
  var scopeVersion = Math.max(0, Number(engagement.scopeVersion) || 0)
  var scopeSavedAt = engagement.scopeSavedAt || ''

  function scopeEntries(list) {
    return RT.splitLines(list).length
  }

  function currentEntries() {
    return scopeEntries(targets) + scopeEntries(cidrs) + scopeEntries(domains)
  }

  function hasScope() {
    return currentEntries() > 0
  }

  function statusLabel() {
    if (status === 'active') return props.t('scope.activeBadge')
    if (status === 'stopped') return props.t('scope.stoppedBadge')
    if (status === 'completed') return props.t('scope.completedBadge')
    if (status === 'paused') return props.t('scope.pausedBadge')
    return props.t('scope.draftBadge')
  }

  function statusHint() {
    if (status === 'draft') return props.t('scope.saveHint')
    if (status === 'stopped') return props.t('scope.stoppedHint')
    if (status === 'completed') return props.t('scope.completedHint')
    return props.t('scope.activeHint')
  }

  function showFeedback(kind, text) {
    setFeedback({ kind: kind, text: text })
  }

  function feedbackBanner() {
    if (!feedback) return null
    var tone = feedback.kind === 'error' ? 'error' : feedback.kind === 'info' ? 'safe' : 'ok'
    return h30('div', {
      className: 'rt-banner ' + tone,
      role: feedback.kind === 'error' ? 'alert' : 'status',
      'data-rt-feedback': feedback.kind,
    }, feedback.text)
  }

  function scopeCountBox(value, label) {
    return h30('div', { className: 'rt-scope-count' },
      h30('b', null, String(value)),
      h30('span', null, label),
    )
  }

  // Keep an untouched manual form in sync with server-side auto-applied targets,
  // but never overwrite edits the operator is making right now.
  RT.React.useEffect(function () {
    if (scopeDirty) return
    var live = engagement.scope || {}
    setTargets((live.targets || []).join('\n'))
    setCidrs((live.cidrs || []).join('\n'))
    setDomains((live.domains || []).join('\n'))
    setExclusions((live.exclusions || []).join('\n'))
  }, [engagement.scope, scopeDirty])

  function scopeText(en, ru) {
    return uiRu ? ru : en
  }

  function expansionStatusLabel(status) {
    if (status === 'applied') return scopeText('applied', 'применено')
    if (status === 'rejected') return scopeText('rejected', 'отклонено')
    return scopeText('proposed', 'предложено')
  }

  function expansionSourceText(entry) {
    var source = entry.source && typeof entry.source === 'object' ? entry.source : {}
    var factId = source.factId || entry.factId
    var evidenceId = source.evidenceId || entry.evidenceId
    var note = source.note || entry.note
    var bits = []
    if (factId) bits.push('fact ' + factId)
    if (evidenceId) bits.push('evidence ' + evidenceId)
    if (note) bits.push(String(note))
    return bits.length ? bits.join(' · ') : scopeText('no source recorded', 'источник не записан')
  }

  function expansionTime(entry) {
    return entry.resolvedAt || entry.appliedAt || entry.rejectedAt || entry.proposedAt || entry.updatedAt || ''
  }

  function expansionRow(entry) {
    var status = entry.status || 'proposed'
    return h30('div', { className: 'rt-item', key: entry.id, style: { marginTop: 6 } },
      h30('div', { className: 'rt-row', style: { gap: 6, flexWrap: 'wrap', alignItems: 'center' } },
        h30('span', { className: 'rt-chip', 'data-rt-scope-status': status }, expansionStatusLabel(status)),
        h30('span', { className: 'rt-mono', style: { fontSize: 11.5, wordBreak: 'break-all' } }, String(entry.target || '')),
        typeof entry.confidence === 'number' ? h30('span', { className: 'rt-dim', style: { fontSize: 11 } }, Math.round(entry.confidence * 100) + '%') : null,
        entry.root ? h30('span', { className: 'rt-dim', style: { fontSize: 11 } }, '← ' + String(entry.root)) : null,
      ),
      h30('div', { className: 'rt-dim', style: { fontSize: 11 } }, expansionSourceText(entry)),
      entry.reason ? h30('div', { style: { fontSize: 11.5, marginTop: 2 } }, String(entry.reason)) : null,
      h30('div', { className: 'rt-dim', style: { fontSize: 10.5, marginTop: 2 } }, RT.fmt.time(expansionTime(entry))),
      status === 'proposed' ? h30('div', { className: 'rt-row', style: { gap: 6, marginTop: 5 } },
        h30(RT.Btn, { size: 'sm', variant: 'primary', disabled: busy || Boolean(resolvingId), onClick: function () { resolveExpansion(entry, 'approve') } }, resolvingId === entry.id ? scopeText('Saving…', 'Сохранение…') : scopeText('Approve', 'Одобрить')),
        h30(RT.Btn, { size: 'sm', variant: 'ghost', disabled: busy || Boolean(resolvingId), onClick: function () { resolveExpansion(entry, 'reject') } }, scopeText('Reject', 'Отклонить')),
      ) : null,
    )
  }

  function resolveExpansion(entry, decision) {
    if (resolvingId) return
    setError('')
    setResolvingId(entry.id)
    props.act('scopeProposalResolve', {
      id: entry.id,
      decision: decision,
      reason: decision === 'approve'
        ? scopeText('Approved in Scope & RoE', 'Одобрено в Scope & RoE')
        : scopeText('Rejected in Scope & RoE', 'Отклонено в Scope & RoE'),
    }).then(function (response) {
      setResolvingId('')
      var value = response && response.result
      if (value && value.ok === false) {
        setError(value.error || value.reason || props.t('common.error'))
        return
      }
      if (props.onSaved) props.onSaved()
    }).catch(function (err) {
      setResolvingId('')
      setError(String(err && err.message || err))
    })
  }

  function buildWithAI() {
    if (!aiPrompt.trim() || aiBusy) return
    setAiBusy(true)
    setError('')
    setAiInfo(null)
    props.act('scopeAiDraft', { prompt: aiPrompt.trim(), lang: props.lang }).then(function (response) {
      setAiBusy(false)
      var value = response ? response.result : null
      if (!value || value.ok === false) {
        setError((value && (value.detail || value.error)) || props.t('common.error'))
        return
      }
      if (value.name && !name.trim()) setName(value.name)
      if (value.client && !client.trim()) setClient(value.client)
      setScopeDirty(true)
      setTargets((value.scope.targets || []).join('\n'))
      setCidrs((value.scope.cidrs || []).join('\n'))
      setDomains((value.scope.domains || []).join('\n'))
      setExclusions((value.scope.exclusions || []).join('\n'))
      setAiInfo(value)
    }).catch(function (err) {
      setAiBusy(false)
      setError(String(err && err.message || err))
    })
  }

  function scopePayload() {
    return {
      name: name.trim() || 'Engagement',
      client: client.trim(),
      scope: {
        targets: RT.splitLines(targets),
        cidrs: RT.splitLines(cidrs),
        domains: RT.splitLines(domains),
        exclusions: RT.splitLines(exclusions),
      },
    }
  }

  function launchIfAuthorized() {
    return props.act('launchAgent', {}).then(function (response) {
      var value = response && response.result
      if (value && value.ok === false) {
        setError(value.warning || value.error || 'Agent launch failed.')
        return false
      }
      return true
    }).catch(function (err) { setError(String(err.message || err)); return false })
  }

  // Save is a draft operation: it stores the scope without starting the
  // engagement and without launching the agent, so it works before RoE.
  function saveOnly() {
    if (saving || starting || busy) return
    setError('')
    setFeedback(null)
    setSaving(true)
    var wasStarted = started
    props.act('saveScope', scopePayload()).then(function (response) {
      setSaving(false)
      var value = response && response.result
      if (value && value.ok === false) {
        setError(value.error || value.message || props.t('common.error'))
        return
      }
      setScopeDirty(false)
      var nextEngagement = value && value.state && value.state.engagement
        ? value.state.engagement
        : (response && response.state && response.state.engagement ? response.state.engagement : null)
      var savedAt = nextEngagement && nextEngagement.scopeSavedAt ? nextEngagement.scopeSavedAt : new Date().toISOString()
      var version = nextEngagement && nextEngagement.scopeVersion ? nextEngagement.scopeVersion : scopeVersion
      showFeedback('ok', (wasStarted ? props.t('scope.savedActive') : props.t('scope.savedDraft'))
        + ' ' + props.t('scope.lastSaved') + ' ' + RT.fmt.time(savedAt)
        + (version ? ' · ' + props.t('scope.version', { n: version }) : ''))
    }).catch(function (err) {
      setSaving(false)
      setError(String(err && err.message || err))
    })
  }

  // Start is the SoW action: it begins the engagement with the current form,
  // then launches the native agent once the RoE is accepted.
  function startNow() {
    if (saving || starting || busy) return
    setError('')
    setFeedback(null)
    if (!hasScope()) {
      setError(props.t('scope.startNeedsScope'))
      return
    }
    setStarting(true)
    props.act('startEngagement', scopePayload()).then(function (response) {
      var value = response && response.result
      if (value && value.ok === false) {
        setStarting(false)
        setError(value.error || value.message || props.t('common.error'))
        return null
      }
      setScopeDirty(false)
      if (!roe.accepted) {
        setStarting(false)
        showFeedback('info', props.t('scope.startNoRoe'))
        return null
      }
      // A domain root authorizes its subdomains; enrich it in the background so
      // the recon team and OSINT board see the real estate without waiting.
      var startedScope = ((value && value.state) || {}).engagement || {}
      ;((startedScope.scope || {}).domains || []).slice(0, 5).forEach(function (domain) {
        props.act('scopeEnrich', { target: domain }).catch(function () { /* enrichment is best effort */ })
      })
      return launchIfAuthorized().then(function (launched) {
        setStarting(false)
        if (launched) {
          showFeedback('ok', props.t('scope.startDone'))
          if (props.onSaved) props.onSaved()
        } else {
          showFeedback('error', props.t('scope.startLaunchFailed'))
        }
      })
    }).catch(function (err) {
      setStarting(false)
      setError(String(err && err.message || err))
    })
  }

  function stopNow() {
    setError('')
    props.act('stopEngagement', {}).then(function (response) {
      var value = response && response.result
      var warnings = value && Array.isArray(value.warnings) ? value.warnings : []
      if (warnings.length) setError(warnings.join(' '))
      setStopConfirm(false)
      if (props.onSaved) props.onSaved()
    }).catch(function (err) { setError(String(err.message || err)) })
  }

  function restartNow() {
    setError('')
    props.act('restartEngagement', {}).then(function (response) {
      var value = response && response.result
      var warnings = value && Array.isArray(value.warnings) ? value.warnings : []
      if (warnings.length) setError(warnings.join(' '))
      return launchIfAuthorized().then(function (launched) {
        if (!launched) return
        setRestartConfirm(false)
        if (props.onSaved) props.onSaved()
      })
    }).catch(function (err) { setError(String(err.message || err)) })
  }

  function accept() {
    if (!confirmed) {
      setError(props.t('roe.required'))
      return
    }
    setError('')
    setFeedback(null)
    props.act('acceptRoe', {
      confirmed: true,
      client: client.trim(),
      contact: contact.trim(),
      notes: notes.trim(),
    }).then(function () {
      showFeedback('ok', props.t('roe.accepted'))
      if (!started) {
        if (props.onSaved) props.onSaved()
        return null
      }
      return launchIfAuthorized().then(function (launched) {
        if (launched) {
          showFeedback('ok', props.t('scope.startDone'))
          if (props.onSaved) props.onSaved()
        }
      })
    }).catch(function (err) { setError(String(err.message || err)) })
  }

  return h30(RT.Drawer, { title: props.t('scope.title'), icon: 'shield', onClose: props.onClose },
    error ? h30('div', { className: 'rt-banner error', role: 'alert' }, error) : null,
    feedbackBanner(),
    h30('div', { className: 'rt-scope-status', 'data-state': status, 'data-rt-scope-state': status, 'aria-live': 'polite' },
      h30('div', { className: 'rt-scope-status-head' },
        h30(RT.Badge, { tone: status === 'draft' ? 'neutral' : status === 'stopped' ? 'danger' : status === 'completed' ? 'default' : 'safe' }, statusLabel()),
        scopeDirty
          ? h30('span', { className: 'rt-scope-dirty' }, props.t('scope.unsaved'))
          : h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('scope.clean')),
        h30('span', { className: 'rt-spacer' }),
        h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, roe.accepted ? props.t('scope.roeReady') : props.t('scope.roeMissing')),
      ),
      h30('div', { className: 'rt-scope-status-meta' },
        h30('span', null, props.t('scope.lastSaved') + ': ' + (scopeSavedAt ? RT.fmt.time(scopeSavedAt) : props.t('scope.notSaved'))),
        scopeVersion ? h30('span', null, '· ' + props.t('scope.version', { n: scopeVersion })) : null,
        h30('span', null, '· ' + props.t('scope.entries', { n: currentEntries() })),
      ),
      h30('div', { className: 'rt-scope-counts' },
        scopeCountBox(scopeEntries(targets), props.t('scope.stat.targets')),
        scopeCountBox(scopeEntries(cidrs), props.t('scope.stat.cidrs')),
        scopeCountBox(scopeEntries(domains), props.t('scope.stat.domains')),
        scopeCountBox(scopeEntries(exclusions), props.t('scope.stat.exclusions')),
      ),
      h30('div', { className: 'rt-scope-note' }, statusHint()),
    ),
    h30('div', { className: 'rt-scope-actions', role: 'group', 'aria-label': props.t('scope.actions') },
      h30(RT.Btn, {
        size: 'sm',
        variant: 'default',
        disabled: busy || saving || starting,
        onClick: saveOnly,
        title: props.t('scope.saveHint'),
        ariaBusy: saving ? 'true' : undefined,
        data: { 'data-rt-scope-action': 'save' },
      }, saving ? props.t('scope.saving') : props.t('scope.save')),
      !started ? h30(RT.Btn, {
        size: 'sm',
        variant: 'primary',
        disabled: busy || saving || starting || !hasScope(),
        onClick: startNow,
        title: !hasScope() ? props.t('scope.startNeedsScope') : props.t('scope.startHint'),
        ariaBusy: starting ? 'true' : undefined,
        data: { 'data-rt-scope-action': 'start' },
      }, starting ? props.t('start.starting') : props.t('start.button')) : null,
    ),
    !started && !hasScope() ? h30('div', { className: 'rt-scope-note' }, props.t('scope.startNeedsScope')) : null,
    h30(RT.Field, { label: props.t('start.name') }, h30(RT.Input, { value: name, onChange: function (event) { setScopeDirty(true); setFeedback(null); setName(event.target.value) } })),
    h30(RT.Field, { label: props.t('start.client') }, h30(RT.Input, { value: client, onChange: function (event) { setScopeDirty(true); setFeedback(null); setClient(event.target.value) } })),
    h30('div', { className: 'rt-ai-scope' },
      h30('div', { className: 'rt-section-title', style: { marginBottom: 4 } }, props.t('scope.ai.title')),
      h30(RT.Field, { label: props.t('scope.ai.prompt') },
        h30(RT.Textarea, {
          value: aiPrompt,
          placeholder: props.t('scope.ai.placeholder'),
          onChange: function (event) { setAiPrompt(event.target.value) },
          style: { minHeight: 64 },
        }),
      ),
      h30('div', { className: 'rt-row', style: { gap: 8, alignItems: 'center', flexWrap: 'wrap' } },
        h30(RT.Btn, { size: 'sm', onClick: buildWithAI, disabled: aiBusy || !aiPrompt.trim(), 'aria-busy': aiBusy ? 'true' : 'false' }, aiBusy ? props.t('scope.ai.busy') : props.t('scope.ai.build')),
        h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('scope.ai.hint')),
      ),
      aiInfo ? h30('div', { className: 'rt-item', style: { marginTop: 6 } },
        h30('div', { className: 'rt-row' },
          h30('span', { className: 'rt-chip' }, props.t('scope.ai.confidence') + ': ' + Math.round(Number(aiInfo.confidence || 0) * 100) + '%'),
          aiInfo.provider ? h30('span', { className: 'rt-dim' }, String(aiInfo.provider) + (aiInfo.model ? ' / ' + aiInfo.model : '')) : null,
        ),
        aiInfo.summary ? h30('div', { style: { fontSize: 11.5, marginTop: 4 } }, String(aiInfo.summary)) : null,
        (aiInfo.assumptions || []).length ? h30('div', { style: { fontSize: 11.5, marginTop: 4 } },
          h30('strong', null, props.t('scope.ai.assumptions') + ': '),
          (aiInfo.assumptions || []).slice(0, 6).join(' · '),
        ) : null,
        h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 4 } }, props.t('scope.ai.applied')),
      ) : null,
    ),
    h30('div', { className: 'rt-grid2' },
      h30(RT.Field, { label: props.t('scope.targets') }, h30(RT.Textarea, { value: targets, placeholder: props.t('scope.placeholder'), onChange: function (event) { setScopeDirty(true); setFeedback(null); setTargets(event.target.value) } })),
      h30(RT.Field, { label: props.t('scope.exclusions') }, h30(RT.Textarea, { value: exclusions, placeholder: props.t('scope.placeholder'), onChange: function (event) { setScopeDirty(true); setFeedback(null); setExclusions(event.target.value) } })),
      h30(RT.Field, { label: props.t('scope.cidrs') }, h30(RT.Textarea, { value: cidrs, placeholder: '10.0.0.0/24', onChange: function (event) { setScopeDirty(true); setFeedback(null); setCidrs(event.target.value) }, style: { minHeight: 48 } })),
      h30(RT.Field, { label: props.t('scope.domains') }, h30(RT.Textarea, { value: domains, placeholder: 'example.com', onChange: function (event) { setScopeDirty(true); setFeedback(null); setDomains(event.target.value) }, style: { minHeight: 48 } })),
    ),
    h30('div', { className: 'rt-section', 'data-rt-scope-expansion': 'controls' },
      h30('div', { className: 'rt-section-title' }, scopeText('Scope expansion', 'Расширение скоупа')),
      h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, scopeText(
        'Agent discoveries inside an authorized root are applied automatically with their source fact. Targets outside every root wait here for your approval; exclusions and metadata endpoints are always refused.',
        'Находки агента внутри авторизованного корня применяются автоматически с указанием факта-источника. Цели вне всех корней ждут здесь вашего одобрения; исключения и metadata-эндпоинты отклоняются всегда.',
      )),
      expansionEntries.length === 0
        ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 6 } }, scopeText('No discovered targets yet.', 'Обнаруженных целей пока нет.'))
        : null,
      pendingExpansions.length ? h30('div', { style: { marginTop: 8 } },
        h30('div', { className: 'rt-section-title' }, scopeText('Pending approval', 'Ожидают одобрения') + ' · ' + pendingExpansions.length),
        pendingExpansions.slice(-8).reverse().map(expansionRow),
      ) : null,
      appliedExpansions.length ? h30('div', { style: { marginTop: 8 } },
        h30('div', { className: 'rt-section-title' }, scopeText('Applied', 'Применено') + ' · ' + appliedExpansions.length),
        appliedExpansions.map(expansionRow),
      ) : null,
      rejectedExpansions.length ? h30('div', { style: { marginTop: 8 } },
        h30('div', { className: 'rt-section-title' }, scopeText('Rejected', 'Отклонено') + ' · ' + rejectedExpansions.length),
        rejectedExpansions.map(expansionRow),
      ) : null,
      appliedExpansions.length ? h30('div', { className: 'rt-dim', style: { fontSize: 10.5, marginTop: 6 } }, scopeText('Applied targets are already in the engagement scope; your manual edits above are left untouched.', 'Применённые цели уже в скоупе работ; ваши ручные правки выше не изменяются.')) : null,
    ),
    started ? h30('div', { className: 'rt-section', 'data-rt-lifecycle': 'controls' },
      h30('div', { className: 'rt-section-title' }, props.t('scope.lifecycle')),
      stopConfirm
        ? h30('div', { className: 'rt-banner error', role: 'alert' },
          h30('div', null, props.t('scope.stopConfirm')),
          h30('div', { className: 'rt-row', style: { marginTop: 6 } },
            h30(RT.Btn, { size: 'sm', variant: 'danger', onClick: stopNow }, props.t('scope.stop')),
            h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setStopConfirm(false) } }, props.t('common.cancel')),
          ),
        )
        : h30('div', { className: 'rt-row', style: { gap: 6, flexWrap: 'wrap' } },
          engagement.status === 'paused' ? h30(RT.Btn, { size: 'sm', variant: 'primary', disabled: busy, onClick: function () {
            setBusy(true)
            props.act('resumeEngagement', {}).then(function () { setBusy(false); showFeedback('ok', scopeText('Engagement resumed.', 'Engagement возобновлён.')); if (props.onSaved) props.onSaved() }).catch(function (err) { setBusy(false); setError(String(err && err.message || err)) })
          } }, scopeText('Resume', 'Продолжить')) : null,
          !stopped && !completed ? h30(RT.Btn, { size: 'sm', variant: 'danger', disabled: busy, onClick: function () { setStopConfirm(true) } }, props.t('scope.stop')) : null,
          roe.accepted ? h30(RT.Btn, { size: 'sm', disabled: busy, onClick: function () { setRestartConfirm(true) } }, props.t('scope.restart')) : null,
        ),
      restartConfirm && roe.accepted
        ? h30('div', { className: 'rt-banner error', role: 'alert', style: { marginTop: 6 } },
          h30('div', null, props.t('scope.restartConfirm')),
          h30('div', { className: 'rt-row', style: { marginTop: 6 } },
            h30(RT.Btn, { size: 'sm', variant: 'danger', onClick: restartNow }, props.t('scope.restart')),
            h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setRestartConfirm(false) } }, props.t('common.cancel')),
          ),
        ) : null,
    ) : null,
    h30('div', { className: 'rt-divider' }),
    h30('div', { className: 'rt-section-title' }, props.t('roe.title')),
    roe.accepted
      ? h30('div', { className: 'rt-col' },
        h30('div', { className: 'rt-banner safe' },
          props.t('status.roeOk'),
          roe.acceptedAt ? ' · ' + RT.fmt.time(roe.acceptedAt) : '',
          roe.client ? ' · ' + roe.client : '',
        ),
        scopeDirty ? h30('div', { className: 'rt-banner error', role: 'alert', style: { marginTop: 6 } },
          scopeText('Scope changed. Save the scope and re-confirm the Rules of Engagement before further testing.', 'Область изменена. Сохраните область и повторно подтвердите RoE перед дальнейшим тестированием.'),
        ) : null,
      )
      : h30('div', { className: 'rt-col' },
        roe && roe.invalidationReason ? h30('div', { className: 'rt-banner error', role: 'alert' },
          scopeText('Rules of Engagement require re-acceptance: ', 'Требуется повторное подтверждение RoE: ') + String(roe.invalidationReason),
          roe.previousAcceptedAt ? ' · ' + scopeText('previous acceptance', 'предыдущее подтверждение') + ' ' + RT.fmt.time(roe.previousAcceptedAt) : '',
        ) : null,
        h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('roe.intro')),
        started ? h30('div', { className: 'rt-warn', style: { fontSize: 11.5 } }, props.t('roe.launchHint')) : null,
        h30(RT.Field, { label: props.t('roe.contact') }, h30(RT.Input, { value: contact, onChange: function (event) { setContact(event.target.value) } })),
        h30(RT.Field, { label: props.t('roe.notes') }, h30(RT.Textarea, { value: notes, onChange: function (event) { setNotes(event.target.value) } })),
        h30('label', { className: 'rt-row', style: { alignItems: 'flex-start', gap: 7, fontSize: 11.5 } },
          h30('input', { type: 'checkbox', checked: confirmed, onChange: function (event) { setConfirmed(event.target.checked) }, style: { marginTop: 2 } }),
          h30('span', null, props.t('roe.confirm')),
        ),
        h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('roe.disclaimer')),
        h30(RT.Btn, { size: 'sm', variant: 'primary', disabled: busy || !confirmed, onClick: accept }, props.t('roe.accept')),
      ),
  )
}

RT.components.ModeModal = function (props) {
  var next = props.next
  return h30(RT.Modal, {
    title: props.t(next === 'default' ? 'mode.confirmTitle' : 'mode.title'),
    onClose: props.onClose,
    footer: [
      h30(RT.Btn, { key: 'cancel', size: 'sm', variant: 'ghost', onClick: props.onClose }, props.t('mode.cancel')),
      h30(RT.Btn, {
        key: 'ok', size: 'sm', variant: next === 'default' ? 'danger' : 'primary', disabled: props.busy,
        onClick: function () { props.onConfirm(next) },
      }, props.t(next === 'default' ? 'mode.switchToDefault' : 'mode.switchToSafe')),
    ],
  },
    h30('div', { className: 'rt-dim' }, props.t(next === 'default' ? 'mode.confirmBody' : 'mode.safeDesc')),
  )
}

RT.components.StartPanel = function (props) {
  // The first-run panel reuses the scope drawer content inline in the graph tab.
  return h30('div', { className: 'rt-section' },
    h30('div', { className: 'rt-section-title' }, props.t('start.title')),
    h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginBottom: 6 } }, props.t('start.hint')),
    h30(RT.Btn, { size: 'sm', variant: 'primary', onClick: props.onStart }, props.t('status.start')),
  )
}

/* ===== 40-browser.js ===== */
/* Red Team sidebar — browser session drawer (Chromium sessions from lib/host/browser.js). */

var h40 = RT.h

/* Session cards are bounded so a long-lived engagement cannot flood the drawer. */
var BROWSER_UI_MAX_SESSIONS = 12
var BROWSER_UI_ACTION_MAX = 160

/** Render one action-log value as bounded plain text. */
function browserActionText(value) {
  if (value === undefined || value === null) return ''
  if (typeof value === 'string') return value.slice(0, BROWSER_UI_ACTION_MAX)
  try {
    return JSON.stringify(value).slice(0, BROWSER_UI_ACTION_MAX)
  } catch (error) {
    return String(value).slice(0, BROWSER_UI_ACTION_MAX)
  }
}

/** Screenshot route served by the Host; only files under the session artifact dir. */
function browserShotPath(sessionId, browserId) {
  return '/dsh-redteam/browser/screenshot?sessionId=' +
    encodeURIComponent(sessionId === undefined || sessionId === null ? '' : String(sessionId)) +
    '&id=' + encodeURIComponent(browserId === undefined || browserId === null ? '' : String(browserId)) +
    '&n=latest'
}

/** Newest session first; the status payload is not guaranteed to be ordered. */
function browserSortedSessions(data) {
  var sessions = (data && data.sessions) || []
  return sessions.slice().filter(Boolean).sort(function (a, b) {
    return String((b && b.createdAt) || '').localeCompare(String((a && a.createdAt) || ''))
  })
}

RT.components.BrowserDrawer = function BrowserDrawer(props) {
  var p = props || {}
  var t = typeof p.t === 'function'
    ? p.t
    : function (key, vars) { return RT.t(p.lang || RT.lang, key, vars) }
  var React = RT.React
  var snapshotBrowser = (p.snapshot && p.snapshot.browser) || null

  var statusHook = React.useState(null)
  var localStatus = statusHook[0]
  var setLocalStatus = statusHook[1]
  var busyHook = React.useState(false)
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var errorHook = React.useState('')
  var error = errorHook[0]
  var setError = errorHook[1]
  var closingHook = React.useState('')
  var closing = closingHook[0]
  var setClosing = closingHook[1]
  var shotHook = React.useState({})
  var shotErrors = shotHook[0]
  var setShotErrors = shotHook[1]
  var mounted = React.useRef(true)
  var tried = React.useRef(false)

  function requestStatus() {
    if (typeof p.act !== 'function') {
      setError(t('browser.unavailable'))
      return Promise.resolve()
    }
    setBusy(true)
    return p.act('browserStatus').then(function (response) {
      if (!mounted.current) return
      var value = response && response.result ? response.result : null
      setBusy(false)
      if (value && typeof value === 'object') {
        setLocalStatus(value)
        setError('')
      } else {
        setError(t('browser.unavailable'))
      }
    }, function (failure) {
      if (!mounted.current) return
      setBusy(false)
      setError(t('browser.unavailable') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function closeSession(session) {
    if (!session || !session.id || typeof p.act !== 'function' || closing === session.id) return
    setClosing(session.id)
    setError('')
    p.act('browserClose', { id: session.id }).then(function (response) {
      if (!mounted.current) return
      setClosing('')
      var value = response && response.result ? response.result : null
      if (value && value.ok === false) {
        setError(String(value.error || value.detail || t('browser.unavailable')))
        return
      }
      if (typeof p.onReload === 'function') p.onReload()
      else requestStatus()
    }, function (failure) {
      if (!mounted.current) return
      setClosing('')
      setError(t('browser.unavailable') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function markShotError(id) {
    setShotErrors(function (previous) {
      if (previous && previous[id]) return previous
      var next = Object.assign({}, previous || {})
      next[id] = true
      return next
    })
  }

  React.useEffect(function () {
    mounted.current = true
    return function () { mounted.current = false }
  }, [])

  React.useEffect(function () {
    if (snapshotBrowser || localStatus || tried.current) return undefined
    tried.current = true
    requestStatus()
    return undefined
  }, [snapshotBrowser, localStatus])

  var data = localStatus || snapshotBrowser || {}
  var allSessions = browserSortedSessions(data)
  var sessions = allSessions.slice(0, BROWSER_UI_MAX_SESSIONS)
  var available = Boolean(data.available)
  var executable = data.executable ? String(data.executable) : ''
  var version = data.version ? String(data.version) : ''
  var activeCount = data.active === undefined || data.active === null
    ? allSessions.length
    : (Number(data.active) || 0)
  var maxSessions = Number(data.maxSessions) || 0

  var statusRow = h40('div', { className: 'rt-row' },
    h40(RT.Icon, { name: 'globe', size: 15 }),
    h40('strong', null, t('browser.session')),
    h40(RT.Badge, { tone: available ? 'default' : 'danger' },
      available ? t('browser.available') : t('browser.unavailable')),
    h40('span', { className: 'rt-spacer' }),
    h40(RT.Btn, {
      size: 'sm',
      variant: 'ghost',
      onClick: requestStatus,
      disabled: busy,
      title: t('browser.refresh'),
      ariaLabel: t('browser.refresh'),
    },
      h40(RT.Icon, { name: 'refresh' }),
      h40('span', null, t('browser.refresh')),
    ),
  )

  var runtimeLine = h40('div', { className: 'rt-row' },
    h40('span', { className: 'rt-mono rt-dim', style: { fontSize: 10.5, wordBreak: 'break-all', minWidth: 0 } },
      [executable, version].filter(Boolean).join(' · ')),
    h40('span', { className: 'rt-spacer' }),
    h40('span', { className: 'rt-dim', style: { fontSize: 10.5 } },
      t('browser.session') + ' ' + activeCount + ' / ' + maxSessions),
  )

  var scopeNote = h40('div', { className: 'rt-row rt-dim', style: { fontSize: 11, alignItems: 'flex-start' } },
    h40(RT.Icon, { name: 'shield', size: 13 }),
    h40('span', { style: { flex: '1 1 160px', minWidth: 0 } }, t('browser.scopeNote')),
  )

  function renderShot(session) {
    var label = h40('div', { className: 'rt-dim', style: { fontSize: 10.5, marginTop: 6 } }, t('browser.latestShot'))
    if (!session.latestScreenshot || (shotErrors && shotErrors[session.id])) {
      return h40('div', null, label,
        h40('div', { className: 'rt-dim', style: { fontSize: 11 } }, t('browser.noShot')),
      )
    }
    return h40('div', null, label,
      h40('img', {
        src: browserShotPath(p.sessionId, session.id),
        alt: t('browser.latestShot'),
        loading: 'lazy',
        onError: function () { markShotError(session.id) },
        style: {
          display: 'block',
          width: '100%',
          maxWidth: '100%',
          maxHeight: 220,
          objectFit: 'contain',
          borderRadius: 6,
          marginTop: 3,
          background: 'var(--dsw-alias-bg-layer-2, #252932)',
        },
      }),
    )
  }

  function renderSession(session) {
    var title = session.title || session.url || session.id || ''
    var isLive = session.active === undefined ? true : Boolean(session.active)
    var lastAction = browserActionText(session.lastAction)
    var counts = h40('div', {
      className: 'rt-row',
      role: 'status',
      'aria-live': 'polite',
      style: { marginTop: 4 },
    },
      h40('span', { className: 'rt-chip' }, t('browser.screenshots') + ' ' + (Number(session.screenshotCount) || 0)),
      h40('span', { className: 'rt-chip' }, t('browser.network') + ' ' + (Number(session.networkCount) || 0)),
      h40('span', { className: 'rt-chip' }, t('browser.console') + ' ' + (Number(session.consoleCount) || 0)),
    )
    return h40('div', { key: session.id || title, className: 'rt-item rt-col', style: { gap: 2 } },
      h40('div', { className: 'rt-row' },
        h40(RT.Icon, { name: 'globe', size: 13 }),
        h40('strong', { style: { wordBreak: 'break-all', minWidth: 0 } }, title),
        h40('span', { className: 'rt-spacer' }),
        h40(RT.Badge, { tone: isLive ? 'default' : 'neutral' }, isLive ? t('browser.active') : t('browser.session')),
      ),
      session.url
        ? h40('div', { className: 'rt-row', style: { marginTop: 2, alignItems: 'flex-start' } },
          h40('span', { className: 'rt-dim', style: { fontSize: 10.5, flex: 'none' } }, t('browser.url')),
          h40('span', { className: 'rt-mono rt-dim', style: { wordBreak: 'break-all', minWidth: 0 } }, String(session.url)),
        )
        : null,
      h40('div', { className: 'rt-row', style: { fontSize: 10.5, marginTop: 3 } },
        h40('span', { className: 'rt-dim' }, t('browser.session') + ' ' + RT.fmt.time(session.createdAt)),
        h40('span', { className: 'rt-dim' }, '·'),
        h40('span', { className: 'rt-dim' }, t('browser.lastAction') + ' ' + RT.fmt.time(session.lastActionAt)),
      ),
      counts,
      lastAction
        ? h40('div', { className: 'rt-row', style: { fontSize: 11, marginTop: 4, alignItems: 'flex-start' } },
          h40('span', { className: 'rt-dim', style: { flex: 'none' } }, t('browser.lastAction')),
          h40('span', { className: 'rt-mono', style: { wordBreak: 'break-all', minWidth: 0, flex: '1 1 120px' } }, lastAction),
        )
        : null,
      renderShot(session),
      h40('div', { className: 'rt-row', style: { marginTop: 6 } },
        h40(RT.Btn, {
          size: 'sm',
          variant: 'danger',
          onClick: function () { closeSession(session) },
          disabled: closing === session.id,
          title: t('browser.close'),
          ariaLabel: t('browser.close'),
        }, t('browser.close')),
      ),
    )
  }

  return h40(RT.Drawer, {
    title: t('browser.title'),
    icon: 'globe',
    onClose: p.onClose,
  },
    error ? h40('div', { className: 'rt-banner error', role: 'alert' }, error) : null,
    h40('div', { className: 'rt-col', style: { gap: 5 } },
      statusRow,
      h40('div', { className: 'rt-dim', style: { fontSize: 11 } }, t('browser.subtitle')),
      runtimeLine,
      scopeNote,
    ),
    sessions.length === 0
      ? h40(RT.Empty, {
        icon: 'globe',
        title: t('browser.noSessions'),
        hint: t('browser.startedByAgent'),
      })
      : h40('div', { className: 'rt-col', style: { gap: 8 } }, sessions.map(renderSession)),
  )
}

/* ===== 40-team.js ===== */
/* Red Team sidebar — Team tab: roles, shared tasks, budgets and independent QC. */

var h40 = RT.h
var t40 = RT.t

function teamLabel(props, key, vars) {
  if (props && typeof props.t === 'function') return props.t(key, vars)
  return t40((props && props.lang) || RT.lang, key, vars)
}

function teamArray(value) {
  if (Array.isArray(value)) return value
  if (!value || typeof value !== 'object') return []
  return Object.keys(value).map(function (key) {
    var item = value[key]
    if (!item || typeof item !== 'object') return null
    return Object.assign({ id: item.id || key }, item)
  }).filter(Boolean)
}

function teamNumber(value) {
  if (value === null || value === undefined || value === '') return null
  var number = Number(value)
  return isFinite(number) ? number : null
}

/** Snapshot may expose the TeamStatus directly or under teamStatus. */
function teamStatusOf(snapshot) {
  var source = snapshot || {}
  var candidates = [source.teamStatus, source.team]
  for (var index = 0; index < candidates.length; index += 1) {
    var value = candidates[index]
    if (!value || typeof value !== 'object') continue
    if (Array.isArray(value.tasks) || value.tasks) return value
    if (value.roles || value.team) return value
  }
  return null
}

function teamTasksOf(team) {
  return teamArray(team && team.tasks)
}

function teamRoleEntry(entry) {
  if (typeof entry === 'string') return { id: entry, title: entry }
  if (!entry || typeof entry !== 'object') return null
  return Object.assign({ id: entry.id || entry.role, title: entry.title || entry.id || entry.role }, entry)
}

function teamRolesOf(team, tasks) {
  var roles = teamArray(team && team.roles).map(teamRoleEntry).filter(function (role) { return role && role.id })
  if (roles.length > 0) return roles
  var seen = {}
  ;(tasks || []).forEach(function (task) {
    var id = task && task.role
    if (!id || seen[id]) return
    seen[id] = true
    roles.push({ id: id, title: id, phase: task.phase })
  })
  return roles
}

function teamPlanOf(snapshot, team) {
  var source = snapshot || {}
  return source.plan || (team && team.plan) || (source.teamStatus && source.teamStatus.plan) || null
}

function teamPlanStepsOf(plan) {
  if (!plan || typeof plan !== 'object') return []
  if (Array.isArray(plan.steps)) return plan.steps
  if (plan.plan && Array.isArray(plan.plan.steps)) return plan.plan.steps
  return []
}

function teamStepsSummary(plan) {
  var steps = plan && plan.steps
  if (Array.isArray(steps)) {
    var counted = { total: steps.length, pending: 0, in_progress: 0, done: 0, blocked: 0, skipped: 0 }
    steps.forEach(function (step) {
      var status = teamStatusKey(step && step.status)
      if (counted[status] !== undefined) counted[status] += 1
    })
    return counted
  }
  if (steps && typeof steps === 'object') {
    return {
      total: teamNumber(steps.total) || 0,
      pending: teamNumber(steps.pending) || 0,
      in_progress: teamNumber(steps.in_progress) || 0,
      done: teamNumber(steps.done) || 0,
      blocked: teamNumber(steps.blocked) || 0,
      skipped: teamNumber(steps.skipped) || 0,
    }
  }
  return null
}

function teamStatusKey(status) {
  var value = String(status || '').toLowerCase()
  if (value === 'running' || value === 'active') return 'in_progress'
  if (value === 'completed' || value === 'complete') return 'done'
  if (value === 'failed' || value === 'error') return 'blocked'
  if (value === 'canceled' || value === 'cancelled') return 'cancelled'
  if (value === 'in-review' || value === 'in_review') return 'review'
  if (value === 'open') return 'pending'
  return value || 'pending'
}

var teamStatusOrder = ['pending', 'ready', 'in_progress', 'review', 'done', 'blocked', 'cancelled']
var teamPriorityRank = { critical: 0, high: 1, normal: 2, low: 3 }

function teamPriorityKey(priority) {
  var value = String(priority === null || priority === undefined ? '' : priority).toLowerCase()
  if (value === '1' || value === 'urgent' || value === 'p0') return 'critical'
  if (value === '2') return 'high'
  if (value === '4') return 'low'
  if (value === '5') return 'low'
  if (value === 'medium' || value === '') return 'normal'
  return teamPriorityRank[value] === undefined ? 'normal' : value
}

/* Mirrors the Host transition table so the select cannot offer an invalid move. */
var teamStatusTransitions = {
  pending: ['in_progress', 'blocked'],
  in_progress: ['pending', 'review', 'blocked'],
  review: ['in_progress', 'done', 'blocked'],
  blocked: ['pending', 'in_progress'],
  done: [],
  cancelled: [],
}

function teamStatusDot(status) {
  var key = teamStatusKey(status)
  if (key === 'done') return 'var(--dsw-alias-state-success-primary,#2f9e6b)'
  if (key === 'blocked') return 'var(--dsw-alias-state-error-primary,#e5484d)'
  if (key === 'in_progress') return 'var(--rt-accent)'
  if (key === 'review') return 'var(--dsw-alias-state-warn-primary,#e0a030)'
  if (key === 'cancelled') return 'var(--dsw-alias-state-idle-primary,#6b7280)'
  return 'var(--dsw-alias-state-idle-primary,#6b7280)'
}

function teamUnique(values) {
  var seen = {}
  return (values || []).filter(function (value) {
    if (value === null || value === undefined || value === '') return false
    var key = String(value)
    if (seen[key]) return false
    seen[key] = true
    return true
  })
}

function teamWorstVerdict(verdicts) {
  var order = { block: 3, fail: 3, warn: 2, pass: 1, none: 0 }
  var worst = 'none'
  ;(verdicts || []).forEach(function (verdict) {
    var key = String(verdict || '').toLowerCase()
    if (key === 'blocked') key = 'block'
    if (key === 'failed') key = 'fail'
    if (order[key] === undefined) return
    if (order[key] > order[worst]) worst = key === 'fail' ? 'block' : key
  })
  return worst
}

function teamChecksOf(critic) {
  var checks = teamArray(critic && critic.checks)
  return checks.map(function (check, index) {
    if (typeof check === 'string') return { id: 'check-' + index, detail: check, status: 'pass' }
    return {
      id: check.id || ('check-' + index),
      detail: check.detail || check.label || check.title || '',
      status: String(check.status || check.result || 'pass').toLowerCase(),
    }
  })
}

function teamCheckTone(status) {
  var key = String(status || '').toLowerCase()
  if (key === 'fail' || key === 'failed' || key === 'block' || key === 'blocked' || key === 'error') return 'danger'
  if (key === 'warn' || key === 'warning' || key === 'pending') return 'neutral'
  return 'default'
}

function teamCriticOf(plan, team, tasks, extra) {
  var source = (plan && plan.critic) || (team && team.critic) || extra || null
  var checks = source ? teamChecksOf(source) : []
  var verdict = source ? String(source.verdict || source.status || '').toLowerCase() : ''
  var derived = false
  if (!verdict || verdict === 'none') {
    derived = !source
    verdict = teamWorstVerdict((tasks || []).map(function (task) {
      return task && task.critic ? task.critic.verdict : null
    }))
    ;(tasks || []).forEach(function (task) {
      if (!task || !task.critic) return
      teamChecksOf(task.critic).forEach(function (check) {
        if (checks.length < 12) checks.push(Object.assign({}, check, { id: (task.id || 'task') + ':' + check.id }))
      })
    })
  }
  if (verdict === 'fail' || verdict === 'failed') verdict = 'block'
  if (verdict === 'ok' || verdict === 'approved') verdict = 'pass'
  if (!verdict) verdict = 'none'
  return { verdict: verdict, checks: checks, derived: derived }
}

function teamBudgetRows(plan, team) {
  var keys = ['tools', 'tokens', 'minutes']
  var rows = []
  keys.forEach(function (key) {
    var max = null
    var used = 0
    var source = plan && plan.budget && plan.budget[key]
    if (source && typeof source === 'object') {
      max = teamNumber(source.max)
      used = teamNumber(source.consumed) || 0
    } else {
      if (plan && plan.limits) max = teamNumber(plan.limits[key])
      if (max === null && team && team.budget) max = teamNumber(team.budget[key])
      if (plan && plan.consumed) used = teamNumber(plan.consumed[key]) || 0
    }
    if (max === null && used === 0) return
    if (max !== null && max <= 0) max = null
    var left = max === null ? null : Math.max(0, max - used)
    var percent = max ? Math.min(100, Math.round((used / max) * 100)) : 0
    rows.push({ key: key, max: max, used: used, left: left, percent: percent })
  })
  return rows
}

/** Select the prompt text a task (or plan) carries, tolerating host variants. */
function teamPromptOf(task, plan, team, draft) {
  if (draft) return String(draft)
  if (task && task.prompt) return String(task.prompt)
  if (task && task.teamTask && task.teamTask.prompt) return String(task.teamTask.prompt)
  if (plan && typeof plan.prompt === 'string' && plan.prompt) return String(plan.prompt)
  if (plan && typeof plan.delegationPrompt === 'string' && plan.delegationPrompt) return String(plan.delegationPrompt)
  if (team && typeof team.prompt === 'string' && team.prompt) return String(team.prompt)
  return ''
}

function teamResultPrompt(response) {
  if (!response || typeof response !== 'object') return ''
  if (typeof response.prompt === 'string') return response.prompt
  var result = response.result
  if (result && typeof result === 'object') {
    if (typeof result.prompt === 'string') return result.prompt
    if (result.teamTask && typeof result.teamTask.prompt === 'string') return result.teamTask.prompt
    if (typeof result.message === 'string' && result.prompt === undefined) return ''
  }
  if (response.teamTask && typeof response.teamTask.prompt === 'string') return response.teamTask.prompt
  return ''
}

/* ------------------------- kanban board helpers --------------------------- */

/* Timestamps in the snapshot may be ISO strings or epoch milliseconds. */
function teamTimeMs(value) {
  if (value === null || value === undefined || value === '') return null
  if (typeof value === 'number') return isFinite(value) ? value : null
  var date = new Date(value)
  return isNaN(date.getTime()) ? null : date.getTime()
}

function teamFirstNumber() {
  for (var index = 0; index < arguments.length; index += 1) {
    var value = teamNumber(arguments[index])
    if (value !== null) return value
  }
  return null
}

/** Duration in milliseconds; explicit fields win, then a start/end pair. */
function teamDurationOf(task, nowMs) {
  if (!task || typeof task !== 'object') return null
  var direct = teamFirstNumber(task.durationMs, task.duration_ms, task.elapsedMs, task.elapsed_ms)
  if (direct !== null) return Math.max(0, direct)
  if (typeof task.duration === 'number') return Math.max(0, task.duration)
  if (task.duration && typeof task.duration === 'object') {
    direct = teamFirstNumber(task.duration.ms, task.duration.value)
    if (direct !== null) return Math.max(0, direct)
  }
  var result = task.result && typeof task.result === 'object' ? task.result : null
  if (result) {
    direct = teamFirstNumber(result.durationMs, result.duration_ms, result.elapsedMs)
    if (direct !== null) return Math.max(0, direct)
  }
  var start = teamTimeMs(task.startedAt || task.started_at || task.startTime || task.started || (result && (result.startedAt || result.started_at)))
  if (start === null) {
    start = teamTimeMs(task.createdAt || task.created_at)
  }
  if (start === null) return null
  var status = teamStatusKey(task.status)
  var end = null
  if (status === 'in_progress') {
    /* Elapsed time keeps running until the task stops. */
    end = nowMs
  } else {
    end = teamTimeMs(
      task.endedAt || task.ended_at || task.finishedAt || task.completedAt || task.endTime ||
      (result && (result.recordedAt || result.endedAt || result.finishedAt)) ||
      task.updatedAt || task.lastUpdate,
    )
  }
  if (end === null) return null
  return Math.max(0, end - start)
}

/** Last activity timestamp: explicit update, result, rerun or handoff. */
function teamUpdatedOf(task) {
  if (!task || typeof task !== 'object') return null
  var direct = teamTimeMs(task.updatedAt || task.updated_at || task.lastUpdate || task.lastUpdated || task.modifiedAt)
  if (direct !== null) return direct
  if (task.result && typeof task.result === 'object') {
    direct = teamTimeMs(task.result.recordedAt || task.result.updatedAt || task.result.endedAt)
    if (direct !== null) return direct
  }
  var reruns = Array.isArray(task.reruns) ? task.reruns : []
  for (var index = reruns.length - 1; index >= 0; index -= 1) {
    direct = teamTimeMs(reruns[index] && (reruns[index].at || reruns[index].requestedAt))
    if (direct !== null) return direct
  }
  var handoffs = Array.isArray(task.handoffs) ? task.handoffs : []
  for (var handoff = handoffs.length - 1; handoff >= 0; handoff -= 1) {
    direct = teamTimeMs(handoffs[handoff] && (handoffs[handoff].at || handoffs[handoff].createdAt))
    if (direct !== null) return direct
  }
  return teamTimeMs(task.endedAt || task.completedAt || task.startedAt || task.createdAt || task.created_at)
}

/** Actual evidence count plus the number of declared requirements. */
function teamEvidenceOf(task) {
  var count = null
  if (task && typeof task === 'object') {
    count = teamFirstNumber(task.evidenceCount, task.evidence_count)
    if (count === null && task.evidence && typeof task.evidence === 'object' && !Array.isArray(task.evidence)) {
      count = teamFirstNumber(task.evidence.count, task.evidence.total)
      if (count === null && Array.isArray(task.evidence.items)) count = task.evidence.items.length
    }
    if (count === null && Array.isArray(task.evidence)) count = task.evidence.length
    if (count === null && Array.isArray(task.evidenceIds)) count = task.evidenceIds.length
    if (count === null && task.result && typeof task.result === 'object') {
      if (Array.isArray(task.result.evidenceIds)) count = task.result.evidenceIds.length
      else if (Array.isArray(task.result.evidence)) count = task.result.evidence.length
    }
    if (count === null) count = 0
  }
  var requirements = task && Array.isArray(task.evidenceRequirements) ? task.evidenceRequirements.length : 0
  return { count: count || 0, required: requirements }
}

function teamToolBudgetOf(task) {
  if (!task || typeof task !== 'object') return 0
  var value = task.budget && task.budget.tools
  if (value && typeof value === 'object') value = teamFirstNumber(value.max, value.limit, value.total)
  else value = teamNumber(value)
  if (value === null) value = teamFirstNumber(task.toolBudget, task.tool_budget)
  if (value === null && Array.isArray(task.tools)) value = task.tools.length
  return value === null || value < 0 ? 0 : value
}

function teamLaneOf(task) {
  if (!task) return ''
  return String(task.lane || (Array.isArray(task.lanes) && task.lanes[0]) || '')
}

function teamWaveOf(task) {
  if (!task || task.wave === undefined || task.wave === null) return ''
  return String(task.wave)
}

function teamInitials(value) {
  var words = String(value || '').trim().split(/[\s._-]+/).filter(Boolean)
  if (words.length === 0) return '?'
  if (words.length === 1) return words[0].slice(0, 2).toUpperCase()
  return (words[0].charAt(0) + words[words.length - 1].charAt(0)).toUpperCase()
}

function teamShortDuration(ms) {
  if (ms === null || ms === undefined) return '—'
  return RT.fmt && typeof RT.fmt.duration === 'function' ? RT.fmt.duration(ms) : String(ms)
}

/* Thresholds: a task is stuck after 45 min in progress, long-running at 30. */
var teamStuckMs = 45 * 60 * 1000
var teamLongMs = 30 * 60 * 1000

RT.components.TeamPanel = function TeamPanel(props) {
  var p = props || {}
  var React = RT.React
  function t(key, vars) { return teamLabel(p, key, vars) }
  var act = typeof p.act === 'function' ? p.act : function () { return Promise.resolve(null) }
  var snapshot = p.snapshot || {}
  var team = teamStatusOf(snapshot)
  var tasks = teamTasksOf(team)
  var roles = teamRolesOf(team, tasks)
  var plan = teamPlanOf(snapshot, team)
  var planSteps = teamPlanStepsOf(plan)
  var planSummary = teamStepsSummary(plan)
  var budgets = teamBudgetRows(plan, team)
  var critic = teamCriticOf(plan, team, tasks, snapshot.critic || snapshot.planCritic || null)
  var maxParallel = teamNumber(plan && plan.parallel && plan.parallel.max) ||
    teamNumber(team && team.maxParallel) || 0

  var selectedHook = React.useState(null)
  var selectedId = selectedHook[0]
  var setSelectedId = selectedHook[1]
  var statusHook = React.useState('pending')
  var statusDraft = statusHook[0]
  var setStatusDraft = statusHook[1]
  var ownerHook = React.useState('')
  var ownerDraft = ownerHook[0]
  var setOwnerDraft = ownerHook[1]
  var focusHook = React.useState('')
  var focusDraft = focusHook[0]
  var setFocusDraft = focusHook[1]
  var reasonHook = React.useState('')
  var reasonDraft = reasonHook[0]
  var setReasonDraft = reasonHook[1]
  var promptHook = React.useState('')
  var promptDraft = promptHook[0]
  var setPromptDraft = promptHook[1]
  var busyHook = React.useState('')
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var errorHook = React.useState('')
  var error = errorHook[0]
  var setError = errorHook[1]
  var noticeHook = React.useState('')
  var notice = noticeHook[0]
  var setNotice = noticeHook[1]
  var searchHook = React.useState('')
  var search = searchHook[0]
  var setSearch = searchHook[1]
  var roleFilterHook = React.useState('')
  var roleFilter = roleFilterHook[0]
  var setRoleFilter = roleFilterHook[1]
  var ownerFilterHook = React.useState('')
  var ownerFilter = ownerFilterHook[0]
  var setOwnerFilter = ownerFilterHook[1]
  var phaseFilterHook = React.useState('')
  var phaseFilter = phaseFilterHook[0]
  var setPhaseFilter = phaseFilterHook[1]
  var laneFilterHook = React.useState('')
  var laneFilter = laneFilterHook[0]
  var setLaneFilter = laneFilterHook[1]
  var statusFilterHook = React.useState('')
  var statusFilter = statusFilterHook[0]
  var setStatusFilter = statusFilterHook[1]
  var groupHook = React.useState('status')
  var groupBy = groupHook[0]
  var setGroupBy = groupHook[1]
  var pending = Boolean(busy) || Boolean(p.busy)
  var nowMs = Date.now()

  var selectedTask = null
  for (var cursor = 0; cursor < tasks.length; cursor += 1) {
    if (tasks[cursor] && tasks[cursor].id === selectedId) { selectedTask = tasks[cursor]; break }
  }
  var promptText = teamPromptOf(selectedTask, plan, team, promptDraft)
  var hasPlan = Boolean(plan && (plan.hasPlan !== false) && (plan.objective || plan.createdAt || plan.status || planSummary)) ||
    Boolean(team && (team.id || team.status || team.createdAt)) || tasks.length > 0

  function run(action, payload, successKey) {
    if (pending) return Promise.resolve(null)
    setBusy(action)
    setError('')
    setNotice('')
    return Promise.resolve().then(function () {
      return act(action, payload)
    }).then(function (response) {
      setBusy('')
      setNotice(t(successKey || 'team.updated'))
      if (typeof p.onReload === 'function') p.onReload()
      return response
    }).catch(function (failure) {
      setBusy('')
      setError(String((failure && failure.message) || failure))
      return null
    })
  }

  function planTeam() {
    return run('teamPlan', {}, 'team.planned')
  }

  function launchAgent() {
    return run('launchAgent', {}, 'team.launched')
  }

  /* Dependency health is derived from the board itself, so a blocked card can
     say which task blocks it, what that task is called and whether it is done. */
  function dependencyInfo(dependency) {
    var id = typeof dependency === 'string' ? dependency : (dependency && (dependency.id || dependency.taskId))
    id = id === undefined || id === null ? '' : String(id)
    var match = null
    for (var index = 0; index < tasks.length; index += 1) {
      if (tasks[index] && String(tasks[index].id) === id) { match = tasks[index]; break }
    }
    return {
      id: id,
      task: match,
      title: match ? String(match.title || match.id) : '',
      status: match ? teamStatusKey(match.status) : '',
      done: Boolean(match && teamStatusKey(match.status) === 'done'),
      missing: !match,
    }
  }

  function dependencyIds(task) {
    return teamUnique([].concat(task && task.dependencies || [], task && task.blockedBy || []).map(function (dependency) {
      return typeof dependency === 'string' ? dependency : (dependency && (dependency.id || dependency.taskId))
    }))
  }

  function dependencyLine(dependency, compact) {
    var info = dependencyInfo(dependency)
    if (compact) return info.id
    var title = info.title || info.id
    var label = t('team.depBlocked', { id: info.id, title: title })
    if (info.done) return label + ' · ' + t('team.depDone')
    if (info.missing) return label + ' · ' + t('team.depMissing')
    return label + ' (' + t('team.depStatus', { status: t('team.status.' + info.status) }) + '); ' + t('team.depFirst')
  }

  function unmetDependencies(task) {
    return dependencyIds(task).filter(function (id) { return !dependencyInfo(id).done })
  }

  function isReady(task) {
    if (!task) return false
    var status = teamStatusKey(task.status)
    if (status !== 'pending' && status !== 'ready') return false
    if (unmetDependencies(task).length > 0) return false
    return !(Array.isArray(task.blockedReasons) && task.blockedReasons.length > 0)
  }

  function isBlocked(task) {
    if (!task) return false
    if (teamStatusKey(task.status) === 'blocked') return true
    return (Array.isArray(task.blockedReasons) && task.blockedReasons.length > 0) || unmetDependencies(task).length > 0
  }

  /* Waves come from the plan when the host declares them; otherwise the board
     is split by lane owner, and finally by the declared parallel width. */
  function waveGroups() {
    var explicit = []
    if (plan && Array.isArray(plan.waves)) explicit = plan.waves
    else if (plan && plan.parallel && Array.isArray(plan.parallel.waves)) explicit = plan.parallel.waves
    if (explicit.length > 0) {
      return explicit.map(function (wave, index) {
        var ids = Array.isArray(wave) ? wave : (wave && (wave.tasks || wave.ids)) || []
        var members = (Array.isArray(ids) ? ids : []).map(function (id) {
          for (var cursor = 0; cursor < tasks.length; cursor += 1) {
            if (String(tasks[cursor].id) === String(id)) return tasks[cursor]
          }
          return { id: String(id), title: String(id), status: 'pending' }
        })
        return { key: 'wave-' + index, label: t('team.wave', { n: (wave && wave.index) || index + 1 }), tasks: members }
      }).filter(function (group) { return group.tasks.length > 0 })
    }
    var byWave = {}
    var waveOrder = []
    tasks.forEach(function (task) {
      if (!task || task.wave === undefined || task.wave === null) return
      var key = String(task.wave)
      if (!byWave[key]) { byWave[key] = []; waveOrder.push(key) }
      byWave[key].push(task)
    })
    if (waveOrder.length > 0) {
      return waveOrder.map(function (key) {
        return { key: 'wave-' + key, label: t('team.wave', { n: key }), tasks: byWave[key] }
      })
    }
    var owners = teamUnique(tasks.map(function (task) { return task && task.owner })).filter(Boolean)
    if (owners.length > 1) {
      return owners.map(function (owner) {
        return { key: 'lane-' + owner, label: t('team.laneOwner', { name: owner }), tasks: tasks.filter(function (task) { return task && task.owner === owner }) }
      })
    }
    var width = maxParallel
    if (width > 1 && tasks.length > width) {
      var buckets = []
      for (var lane = 0; lane < width; lane += 1) buckets.push([])
      tasks.forEach(function (task, index) { buckets[index % width].push(task) })
      return buckets.map(function (list, index) {
        return { key: 'lane-' + index, label: t('team.lane', { n: index + 1 }), tasks: list.filter(Boolean) }
      }).filter(function (group) { return group.tasks.length > 0 })
    }
    return []
  }

  /* ----------------------------- board model ----------------------------- */

  var boardColumns = [
    { key: 'planned', label: 'team.column.planned', statuses: ['pending', 'ready'] },
    { key: 'in_progress', label: 'team.column.in_progress', statuses: ['in_progress'] },
    { key: 'review', label: 'team.column.review', statuses: ['review'] },
    { key: 'blocked', label: 'team.column.blocked', statuses: ['blocked'] },
    { key: 'done', label: 'team.column.done', statuses: ['done'] },
    { key: 'cancelled', label: 'team.column.cancelled', statuses: ['cancelled'] },
  ]
  var hasCancelled = tasks.some(function (task) { return teamStatusKey(task && task.status) === 'cancelled' })
  var visibleColumns = boardColumns.filter(function (column) { return column.key !== 'cancelled' || hasCancelled })

  /* The board follows the real status. A pending task whose dependency is
     still open stays in Planned and carries a red dependency indicator; it is
     not moved to Blocked, which would empty the queue and overstate blockage. */
  function columnOf(task) {
    var status = teamStatusKey(task && task.status)
    if (status === 'done' || status === 'cancelled' || status === 'review' || status === 'in_progress' || status === 'blocked') return status
    return 'planned'
  }

  function metaOf(task) {
    var duration = teamDurationOf(task, nowMs)
    var status = teamStatusKey(task && task.status)
    var unmet = unmetDependencies(task)
    var blocked = isBlocked(task)
    var stuck = status !== 'done' && status !== 'cancelled' &&
      (status === 'blocked' || (status === 'in_progress' && duration !== null && duration >= teamStuckMs))
    var longRunning = status === 'in_progress' && duration !== null && duration >= teamLongMs
    return {
      duration: duration,
      updated: teamUpdatedOf(task),
      evidence: teamEvidenceOf(task),
      tools: teamToolBudgetOf(task),
      lane: teamLaneOf(task),
      wave: teamWaveOf(task),
      unmet: unmet,
      blocked: blocked,
      blockedDeps: unmet.length > 0,
      stuck: stuck,
      longRunning: longRunning,
      status: status,
      column: columnOf(task),
      priority: teamPriorityKey(task && task.priority),
    }
  }

  var filteredTasks = tasks.filter(function (task) {
    if (!task) return false
    var status = columnOf(task)
    if (statusFilter && status !== statusFilter) return false
    if (roleFilter && String(task.role || '') !== roleFilter) return false
    if (ownerFilter && String(task.owner || '') !== ownerFilter) return false
    if (phaseFilter && String(task.phase || '') !== phaseFilter) return false
    if (laneFilter && teamLaneOf(task) !== laneFilter) return false
    var needle = search.trim().toLowerCase()
    if (needle) {
      var haystack = [task.id, task.title, task.owner, task.role, task.phase, taskLaneOf(task), task.wave, task.deliverable]
        .concat(teamArray(task.focus).map(function (entry) { return typeof entry === 'string' ? entry : (entry && (entry.id || entry.role)) || '' }))
        .concat(dependencyIds(task))
        .join(' ').toLowerCase()
      if (haystack.indexOf(needle) < 0) return false
    }
    return true
  })

  function taskLaneOf(task) { return teamLaneOf(task) }

  var roleOptions = teamUnique(tasks.map(function (task) { return task && task.role }))
  var ownerOptions = teamUnique(tasks.map(function (task) { return task && task.owner })).sort()
  var phaseOptions = teamUnique(tasks.map(function (task) { return task && task.phase }))
  var laneOptions = teamUnique(tasks.map(teamLaneOf))
  var statusOptions = boardColumns.filter(function (column) { return column.key !== 'cancelled' || hasCancelled })
  var filtersActive = Boolean(search.trim() || roleFilter || ownerFilter || phaseFilter || laneFilter || statusFilter)

  function resetFilters() {
    setSearch('')
    setRoleFilter('')
    setOwnerFilter('')
    setPhaseFilter('')
    setLaneFilter('')
    setStatusFilter('')
  }

  function roleTitle(roleId) {
    for (var index = 0; index < roles.length; index += 1) {
      if (roles[index] && roles[index].id === roleId) return roles[index].title || roles[index].id
    }
    return roleId
  }

  function phaseLabel(phaseId) {
    var key = 'phase.' + phaseId
    var label = t(key)
    return label === key ? String(phaseId || '—') : label
  }

  function groupLabel(dimension, value) {
    if (dimension === 'role') return roleTitle(value)
    if (dimension === 'phase') return phaseLabel(value)
    if (dimension === 'owner') return value || t('team.unassigned')
    if (dimension === 'status') return t('team.status.' + teamStatusKey(value))
    return value || '—'
  }

  function groupValue(task, dimension) {
    if (dimension === 'role') return String(task.role || '')
    if (dimension === 'owner') return String(task.owner || '')
    if (dimension === 'phase') return String(task.phase || '')
    if (dimension === 'lane') return teamLaneOf(task)
    return columnOf(task)
  }

  var columns = []
  if (groupBy === 'status') {
    columns = visibleColumns.map(function (column) {
      return { key: column.key, label: t(column.label), status: column.key, tasks: filteredTasks.filter(function (task) { return columnOf(task) === column.key }) }
    })
  } else {
    var values = teamUnique(filteredTasks.map(function (task) { return groupValue(task, groupBy) }))
    values.sort(function (left, right) {
      return groupLabel(groupBy, left).localeCompare(groupLabel(groupBy, right))
    })
    columns = values.map(function (value) {
      return {
        key: groupBy + '-' + (value || 'none'),
        label: groupLabel(groupBy, value),
        status: groupBy === 'status' ? value : '',
        tasks: filteredTasks.filter(function (task) { return groupValue(task, groupBy) === value }),
      }
    })
  }

  var waves = waveGroups()
  var blockedTasks = filteredTasks.filter(function (task) { return metaOf(task).stuck })
  var readyTasks = filteredTasks.filter(isReady)

  var summaryCounts = { total: filteredTasks.length, ready: 0, running: 0, blocked: 0, done: 0 }
  filteredTasks.forEach(function (task) {
    var status = teamStatusKey(task && task.status)
    if (status === 'done') summaryCounts.done += 1
    else if (status === 'in_progress') summaryCounts.running += 1
    if (status === 'blocked') summaryCounts.blocked += 1
    else if (isReady(task)) summaryCounts.ready += 1
  })

  var runningTasks = filteredTasks.filter(function (task) { return metaOf(task).status === 'in_progress' })
  var reviewCount = filteredTasks.filter(function (task) { return metaOf(task).status === 'review' }).length
  var stuckCount = filteredTasks.filter(function (task) { return metaOf(task).stuck }).length
  var oldestTask = null
  var oldestDuration = null
  runningTasks.forEach(function (task) {
    var duration = metaOf(task).duration
    if (duration === null) return
    if (oldestDuration === null || duration > oldestDuration) { oldestDuration = duration; oldestTask = task }
  })

  var ownerRows = teamUnique(filteredTasks.map(function (task) { return task && task.owner })).sort().map(function (owner) {
    var owned = filteredTasks.filter(function (task) { return task && task.owner === owner })
    var active = owned.filter(function (task) { return ['in_progress', 'review'].indexOf(metaOf(task).status) >= 0 }).length
    var ownerRoles = teamUnique(owned.map(function (task) { return task.role }))
    return { owner: owner, count: owned.length, active: active, roles: ownerRoles }
  })

  /* ----------------------------- bubble chart ----------------------------- */

  var chartRows = boardColumns
    .filter(function (column) { return column.key !== 'cancelled' || hasCancelled })
    .filter(function (column) { return filteredTasks.some(function (task) { return columnOf(task) === column.key }) })
  var chartW = 620
  var chartH = 236
  var padL = 92
  var padR = 16
  var padT = 16
  var padB = 30
  var plotW = chartW - padL - padR
  var plotH = chartH - padT - padB
  var rowH = chartRows.length > 0 ? plotH / chartRows.length : plotH
  var maxDuration = 1
  var maxSize = 1
  filteredTasks.forEach(function (task) {
    var meta = metaOf(task)
    if (meta.duration !== null && meta.duration > maxDuration) maxDuration = meta.duration
    var size = meta.tools > 0 ? meta.tools : meta.evidence.count
    if (size > maxSize) maxSize = size
  })
  function chartX(duration) {
    var value = duration === null || duration < 0 ? 0 : duration
    return padL + 6 + Math.sqrt(value / maxDuration) * (plotW - 6)
  }
  function chartY(task) {
    var meta = metaOf(task)
    var row = chartRows.map(function (column) { return column.key }).indexOf(meta.column)
    if (row < 0) row = 0
    var rank = teamPriorityRank[meta.priority]
    if (rank === undefined) rank = 2
    return padT + row * rowH + rowH / 2 + (rank - 1.5) * rowH * 0.13
  }
  function chartRadius(task) {
    var meta = metaOf(task)
    var size = meta.tools > 0 ? meta.tools : meta.evidence.count
    return 4 + Math.sqrt(size / maxSize) * 9
  }
  function chartValueLabel(task) {
    var meta = metaOf(task)
    return (meta.tools > 0 ? t('team.chartSizeValue', { value: meta.tools }) : t('team.chartEvidenceSize', { value: meta.evidence.count }))
  }
  function chartPointLabel(task) {
    var meta = metaOf(task)
    return t('team.chartPoint', {
      title: String(task.title || task.id || ''),
      status: t('team.column.' + meta.column),
      priority: t('team.priority.' + meta.priority),
      duration: teamShortDuration(meta.duration),
      evidence: meta.evidence.count,
      tools: meta.tools,
    })
  }
  function selectFromKey(task, event) {
    if (event && event.key && event.key !== 'Enter' && event.key !== ' ') return
    if (event && typeof event.preventDefault === 'function') event.preventDefault()
    selectTask(task)
  }

  function taskCard(task) {
    var meta = metaOf(task)
    var status = meta.status
    var priority = meta.priority
    var focus = teamArray(task.focus).map(function (entry) {
      return typeof entry === 'string' ? entry : (entry && (entry.id || entry.role)) || ''
    }).filter(Boolean)
    var dependencies = dependencyIds(task)
    var blockedReasons = [].concat(task.blockedReasons || [])
    var taskCritic = task.critic ? teamChecksOf(task.critic) : []
    var selected = task.id === selectedId
    var taskTitle = String(task.title || task.id || t('team.tasks'))
    var updated = meta.updated === null ? '—' : RT.fmt.time(new Date(meta.updated).toISOString())
    function open() { selectTask(task) }
    return h40('div', {
      key: task.id,
      className: 'rt-team-card rt-team-task',
      'data-rt-team': 'task',
      'data-status': status,
      'data-priority': priority,
      'data-role': task.role || '',
      'data-owner': task.owner || '',
      'data-phase': task.phase || '',
      'data-lane': meta.lane,
      'data-stuck': meta.stuck ? 'true' : 'false',
      'data-blocked-deps': meta.blockedDeps ? 'true' : 'false',
      'data-selected': selected ? 'true' : 'false',
      'aria-label': taskTitle + ' · ' + t('team.status.' + status),
      title: taskTitle + ' · ' + t('team.status.' + status),
      onClick: open,
    },
      h40('div', { className: 'rt-team-card-head' },
        h40('span', { className: 'rt-dot', style: { background: teamStatusDot(status) } }),
        h40('span', { className: 'rt-team-id rt-mono', title: t('team.taskId') }, String(task.id || '')),
        h40('strong', { title: taskTitle }, taskTitle),
        h40('span', { className: 'rt-chip' + (priority === 'critical' ? ' rt-err' : priority === 'high' ? ' rt-warn' : '') },
          t('team.priority.' + priority)),
      ),
      h40('div', { className: 'rt-team-meta' },
        task.role ? h40('span', { className: 'rt-chip', 'data-role': task.role }, roleTitle(task.role)) : null,
        h40('span', { className: 'rt-chip', 'data-status': status }, t('team.status.' + status)),
        h40('span', {
          className: 'rt-chip rt-team-owner',
          'data-unassigned': task.owner ? 'false' : 'true',
          title: t('team.responsibleHint'),
        }, t('team.owner') + ': ' + (task.owner || t('team.unassigned'))),
      ),
      focus.length > 0 ? h40('div', { className: 'rt-team-meta' },
        h40('span', { className: 'rt-team-focus', title: t('team.focus') }, t('team.focus') + ': ' + focus.map(roleTitle).join(', ')),
      ) : null,
      h40('div', { className: 'rt-team-meta' },
        meta.lane ? h40('span', { className: 'rt-chip', title: t('team.laneLabel') }, t('team.laneLabel') + ': ' + meta.lane) : null,
        meta.wave ? h40('span', { className: 'rt-chip', title: t('team.waveLabel') }, t('team.waveLabel') + ': ' + meta.wave) : null,
        h40('span', { className: 'rt-chip', 'data-evidence': String(meta.evidence.count), title: t('team.evidenceRequired', { n: meta.evidence.required }) },
          t('team.evidence') + ': ' + String(meta.evidence.count)),
        h40('span', { className: 'rt-chip', title: t('team.lastUpdate') }, t('team.lastUpdate') + ': ' + updated),
        h40('span', { className: 'rt-chip', title: t('team.duration') }, t('team.duration') + ': ' + teamShortDuration(meta.duration)),
        meta.tools > 0 ? h40('span', { className: 'rt-chip', title: t('team.toolBudget') }, t('team.toolBudget') + ': ' + String(meta.tools)) : null,
      ),
      (meta.stuck || meta.longRunning) ? h40('div', { className: 'rt-team-meta' },
        meta.stuck ? h40(RT.Badge, { tone: 'danger', title: t('team.stuckHint') }, t('team.stuckBadge')) : null,
        meta.longRunning ? h40(RT.Badge, { tone: 'neutral', title: t('team.longRunningThreshold', { minutes: 30 }) }, t('team.longBadge')) : null,
      ) : null,
      dependencies.length > 0 ? h40('div', { className: 'rt-team-deps', 'data-rt-team': 'deps' },
        h40('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t('team.dependencies') + ':'),
        dependencies.map(function (dependency) {
          var info = dependencyInfo(dependency)
          return h40('div', {
            key: 'dep-' + info.id,
            className: 'rt-team-dep',
            'data-state': info.done ? 'done' : info.missing ? 'missing' : 'open',
            title: dependencyLine(dependency),
          }, dependencyLine(dependency))
        }),
      ) : null,
      blockedReasons.length > 0 ? h40('div', { className: 'rt-team-reasons' }, blockedReasons.map(function (reason, index) {
        return h40('div', { className: 'rt-team-reason', key: 'reason-' + index }, String(reason))
      })) : null,
      task.deliverable ? h40('div', { className: 'rt-dim rt-team-deliverable', style: { fontSize: 11.5 }, title: String(task.deliverable) }, String(task.deliverable)) : null,
      Array.isArray(task.writeScopes) && task.writeScopes.length ? h40('div', { className: 'rt-team-meta' },
        task.writeScopes.map(function (scope) {
          return h40('span', { key: 'scope-' + scope, className: 'rt-chip rt-mono', title: scope }, String(scope))
        }),
      ) : null,
      taskCritic.length > 0 ? h40('div', { className: 'rt-team-meta' },
        h40(RT.Badge, { tone: teamCheckTone(task.critic.verdict) }, t('team.critic') + ': ' + t('team.critic.' + (task.critic.verdict === 'block' ? 'fail' : task.critic.verdict === 'warn' ? 'warn' : 'pass'))),
        h40('span', { className: 'rt-dim' }, String(taskCritic.length)),
      ) : null,
      h40('div', { className: 'rt-team-actions' },
        h40(RT.Btn, {
          size: 'sm',
          ariaLabel: t('team.openTask') + ' ' + taskTitle,
          onClick: function (event) { event.stopPropagation(); open() },
        }, t('team.openTask')),
      ),
    )
  }

  function selectTask(task) {
    setSelectedId(task && task.id ? String(task.id) : null)
    setStatusDraft(teamStatusKey(task && task.status))
    setOwnerDraft(task && task.owner ? String(task.owner) : '')
    var focus = teamArray(task && task.focus).map(function (entry) {
      return typeof entry === 'string' ? entry : (entry && (entry.id || entry.role)) || ''
    }).filter(Boolean)
    setFocusDraft(focus.join(', '))
    setReasonDraft('')
    setPromptDraft(task && task.prompt ? String(task.prompt) : '')
    setError('')
    setNotice('')
  }

  function updateTask() {
    if (!selectedTask) return Promise.resolve(null)
    return run('teamUpdateTask', { id: selectedTask.id, status: teamStatusKey(statusDraft) })
  }

  function completeTask() {
    if (!selectedTask) return Promise.resolve(null)
    return run('teamUpdateTask', { id: selectedTask.id, status: 'done' })
  }

  function reassign() {
    if (!selectedTask) return Promise.resolve(null)
    if (!ownerDraft.trim()) { setError(t('team.ownerRequired')); return Promise.resolve(null) }
    return run('teamReassign', { id: selectedTask.id, owner: ownerDraft.trim(), reason: reasonDraft.trim() })
  }

  function handoff() {
    if (!selectedTask) return Promise.resolve(null)
    if (!ownerDraft.trim()) { setError(t('team.ownerRequired')); return Promise.resolve(null) }
    if (!reasonDraft.trim()) { setError(t('team.reasonRequired')); return Promise.resolve(null) }
    if (!selectedTask.owner) { setError(t('team.handoffNoOwner')); return Promise.resolve(null) }
    return run('teamHandoff', {
      id: selectedTask.id,
      from: selectedTask.owner,
      to: ownerDraft.trim(),
      note: reasonDraft.trim(),
    })
  }

  function focusAgents() {
    if (!selectedTask) return Promise.resolve(null)
    var agents = focusDraft.split(',').map(function (entry) { return entry.trim() }).filter(Boolean)
    if (agents.length === 0) { setError(t('team.ownerRequired')); return Promise.resolve(null) }
    return run('teamFocus', { id: selectedTask.id, agents: agents, roles: agents, reason: reasonDraft.trim() })
  }

  function runCritic() {
    return run('planCritic', {})
  }

  function finishCopy(text) {
    RT.copyText(text).then(function (ok) {
      if (ok) setNotice(t('team.promptCopied'))
      else setError(t('team.promptFailed'))
    })
  }

  function finishDownload(text) {
    if (typeof document === 'undefined' || typeof document.createElement !== 'function') return
    try {
      var anchor = document.createElement('a')
      anchor.href = 'data:text/markdown;charset=utf-8,' + encodeURIComponent(text)
      anchor.download = 'team-' + (selectedTask && selectedTask.id ? selectedTask.id : 'plan') + '.md'
      anchor.rel = 'noopener noreferrer'
      if (typeof anchor.click === 'function') anchor.click()
    } catch (failure) {
      setError(String((failure && failure.message) || failure))
    }
  }

  function fetchPrompt(then) {
    var payload = selectedTask ? { id: selectedTask.id } : {}
    return Promise.resolve().then(function () {
      return act('teamPrompt', payload)
    }).then(function (response) {
      var text = teamResultPrompt(response)
      if (!text) {
        setError(t('team.promptFailed'))
        return null
      }
      setPromptDraft(text)
      then(text)
      return text
    }).catch(function (failure) {
      setError(String((failure && failure.message) || failure))
      return null
    })
  }

  function copyPrompt() {
    if (promptText) { finishCopy(promptText); return }
    return fetchPrompt(finishCopy)
  }

  function downloadPrompt() {
    if (promptText) { finishDownload(promptText); return }
    return fetchPrompt(finishDownload)
  }

  function roleAssignments(roleId) {
    return teamUnique(tasks.filter(function (task) { return task && task.role === roleId && task.owner })
      .map(function (task) { return task.owner }))
  }

  if (!hasPlan && tasks.length === 0 && roles.length === 0) {
    return h40('div', { className: 'rt-list', style: { padding: 10 }, 'data-rt-team': 'empty' },
      h40(RT.Empty, {
        title: t('team.empty'),
        icon: 'users',
        hint: t('team.emptyHint'),
        action: { label: busy === 'teamPlan' ? t('team.planning') : t('team.plan'), variant: 'primary', onClick: planTeam },
      }),
      notice ? h40('div', { className: 'rt-ok', role: 'status' }, notice) : null,
      error ? h40('div', { className: 'rt-err', role: 'alert' }, error) : null,
    )
  }

  var chartTitleId = 'rt-team-chart-title'
  var chartDescId = 'rt-team-chart-desc'
  var chartEmpty = filteredTasks.length === 0

  return h40('div', { className: 'rt-team', 'data-rt-team': 'root' },
    h40('div', { className: 'rt-team-head' },
      h40('strong', null, t('team.title')),
      h40('span', { className: 'rt-chip' }, t('team.tasks') + ': ' + tasks.length),
      h40('span', { className: 'rt-chip' }, t('team.maxParallel') + ': ' + String(maxParallel || '—')),
      h40('span', { className: 'rt-spacer' }),
      snapshot.engagement && snapshot.engagement.startedAt && !(snapshot.toolRuns || []).length
        ? h40(RT.Btn, {
          size: 'sm',
          disabled: pending,
          ariaLabel: t('team.launchAgent'),
          title: t('team.launchHint'),
          onClick: launchAgent,
        }, busy === 'launchAgent' ? t('team.launching') : t('team.launchAgent'))
        : null,
      h40(RT.Btn, {
        size: 'sm',
        variant: 'primary',
        disabled: pending,
        ariaLabel: t('team.plan'),
        onClick: planTeam,
      }, busy === 'teamPlan' ? t('team.planning') : t('team.plan')),
    ),

    h40('div', { className: 'rt-team-summary', 'data-rt-team': 'summary' },
      h40('div', { className: 'rt-section-title', style: { margin: 0 } }, t('team.summary')),
      h40('div', { className: 'rt-team-counts' },
        h40('div', { className: 'rt-team-count', 'data-count': 'total' },
          h40('b', null, String(summaryCounts.total)), h40('span', null, t('team.summaryTotal'))),
        h40('div', { className: 'rt-team-count', 'data-count': 'ready', 'data-tone': summaryCounts.ready > 0 ? 'ok' : undefined },
          h40('b', null, String(summaryCounts.ready)), h40('span', null, t('team.summaryReady'))),
        h40('div', { className: 'rt-team-count', 'data-count': 'running' },
          h40('b', null, String(summaryCounts.running)), h40('span', null, t('team.summaryRunning'))),
        h40('div', { className: 'rt-team-count', 'data-count': 'blocked', 'data-tone': summaryCounts.blocked > 0 ? 'danger' : undefined },
          h40('b', null, String(summaryCounts.blocked)), h40('span', null, t('team.summaryBlocked'))),
        h40('div', { className: 'rt-team-count', 'data-count': 'done' },
          h40('b', null, String(summaryCounts.done)), h40('span', null, t('team.summaryDone'))),
      ),
      h40('div', { className: 'rt-team-metrics', 'data-rt-team': 'metrics' },
        h40('div', { className: 'rt-team-metric', 'data-metric': 'wip', title: t('team.wip') },
          h40('b', null, String(summaryCounts.running) + ' / ' + String(maxParallel || '—')),
          h40('span', null, t('team.wip'))),
        h40('div', { className: 'rt-team-metric', 'data-metric': 'oldest', title: t('team.oldestInProgress') },
          h40('b', null, oldestTask ? teamShortDuration(oldestDuration) : '—'),
          h40('span', null, t('team.oldestInProgress')),
          oldestTask ? h40('em', null, String(oldestTask.title || oldestTask.id)) : h40('em', null, t('team.oldestNone'))),
        h40('div', { className: 'rt-team-metric', 'data-metric': 'stuck', 'data-tone': stuckCount > 0 ? 'danger' : undefined, title: t('team.stuckHint') },
          h40('b', null, String(stuckCount)),
          h40('span', null, t('team.stuck'))),
        h40('div', { className: 'rt-team-metric', 'data-metric': 'review', title: t('team.reviewCount') },
          h40('b', null, String(reviewCount)),
          h40('span', null, t('team.reviewCount'))),
      ),
      ownerRows.length > 0 ? h40('div', { className: 'rt-team-owners', 'data-rt-team': 'owners' },
        h40('span', { className: 'rt-dim' }, t('team.owners')),
        ownerRows.map(function (row) {
          return h40('span', {
            key: 'owner-' + row.owner,
            className: 'rt-team-owner-chip',
            title: t('team.responsibleHint'),
          },
            h40('span', { className: 'rt-team-avatar', 'aria-hidden': 'true' }, teamInitials(row.owner)),
            h40('span', { className: 'rt-team-owner-name' }, row.owner),
            row.roles.length > 0 ? h40('span', { className: 'rt-dim' }, row.roles.map(roleTitle).join(', ')) : null,
            h40('span', { className: 'rt-chip', title: t('team.activeTasks', { n: row.active }) }, String(row.active) + '/' + String(row.count)),
          )
        }),
      ) : null,
      waves.length > 0 ? h40('div', { className: 'rt-team-waves', 'data-rt-team': 'waves' },
        h40('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t('team.waves')),
        waves.map(function (group) {
          return h40('div', { className: 'rt-team-wave', key: group.key, 'data-wave': group.key },
            h40('b', null, group.label),
            h40('div', { className: 'rt-team-wave-items' }, group.tasks.map(function (task) {
              return h40('span', {
                key: 'wave-task-' + (task.id || task.title),
                className: 'rt-chip',
                'data-status': teamStatusKey(task.status),
                title: (task.title || task.id) + ' · ' + t('team.status.' + teamStatusKey(task.status)),
              }, String(task.title || task.id).slice(0, 40))
            })),
          )
        }),
      ) : null,
    ),

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'board-section' },
      h40('div', { className: 'rt-section-title' }, t('team.board')),
      h40('div', { className: 'rt-team-filterbar', 'data-rt-team': 'filters' },
        h40('label', { className: 'rt-team-filter rt-team-filter-search' },
          h40('span', null, t('team.search')),
          h40(RT.Input, {
            value: search,
            placeholder: t('team.searchPlaceholder'),
            'aria-label': t('team.search'),
            onChange: function (event) { setSearch(event.target.value) },
          }),
        ),
        h40('label', { className: 'rt-team-filter' },
          h40('span', null, t('team.filterRole')),
          h40(RT.Select, {
            value: roleFilter,
            'aria-label': t('team.filterRole'),
            onChange: function (event) { setRoleFilter(event.target.value) },
          }, [h40('option', { key: 'all', value: '' }, t('common.all'))].concat(roleOptions.map(function (role) {
            return h40('option', { key: role, value: role }, roleTitle(role))
          }))),
        ),
        h40('label', { className: 'rt-team-filter' },
          h40('span', null, t('team.filterOwner')),
          h40(RT.Select, {
            value: ownerFilter,
            'aria-label': t('team.filterOwner'),
            onChange: function (event) { setOwnerFilter(event.target.value) },
          }, [h40('option', { key: 'all', value: '' }, t('common.all'))].concat(ownerOptions.map(function (owner) {
            return h40('option', { key: owner, value: owner }, owner)
          }))),
        ),
        h40('label', { className: 'rt-team-filter' },
          h40('span', null, t('team.filterPhase')),
          h40(RT.Select, {
            value: phaseFilter,
            'aria-label': t('team.filterPhase'),
            onChange: function (event) { setPhaseFilter(event.target.value) },
          }, [h40('option', { key: 'all', value: '' }, t('common.all'))].concat(phaseOptions.map(function (phase) {
            return h40('option', { key: phase, value: phase }, phaseLabel(phase))
          }))),
        ),
        h40('label', { className: 'rt-team-filter' },
          h40('span', null, t('team.filterLane')),
          h40(RT.Select, {
            value: laneFilter,
            'aria-label': t('team.filterLane'),
            onChange: function (event) { setLaneFilter(event.target.value) },
          }, [h40('option', { key: 'all', value: '' }, t('common.all'))].concat(laneOptions.map(function (lane) {
            return h40('option', { key: lane, value: lane }, lane)
          }))),
        ),
        h40('label', { className: 'rt-team-filter' },
          h40('span', null, t('team.filterStatus')),
          h40(RT.Select, {
            value: statusFilter,
            'aria-label': t('team.filterStatus'),
            onChange: function (event) { setStatusFilter(event.target.value) },
          }, [h40('option', { key: 'all', value: '' }, t('common.all'))].concat(statusOptions.map(function (column) {
            return h40('option', { key: column.key, value: column.key }, t(column.label))
          }))),
        ),
        h40('label', { className: 'rt-team-filter' },
          h40('span', null, t('team.groupBy')),
          h40(RT.Select, {
            value: groupBy,
            'aria-label': t('team.groupBy'),
            onChange: function (event) { setGroupBy(event.target.value) },
          }, ['status', 'role', 'owner', 'phase', 'lane'].map(function (dimension) {
            return h40('option', { key: dimension, value: dimension }, t('team.group.' + dimension))
          })),
        ),
        filtersActive ? h40(RT.Btn, {
          size: 'sm',
          variant: 'ghost',
          ariaLabel: t('team.resetFilters'),
          onClick: resetFilters,
        }, t('team.resetFilters')) : null,
      ),
      filteredTasks.length === 0
        ? h40('div', { className: 'rt-team-empty', role: 'status' },
          h40('strong', null, t('team.noMatches')),
          h40('span', { className: 'rt-dim' }, t('team.noMatchesHint')))
        : h40('div', { className: 'rt-team-board', 'data-rt-team': 'board', role: 'group', 'aria-label': t('team.board') },
          columns.map(function (column) {
            var headingId = 'rt-team-column-' + column.key
            return h40('div', {
              key: column.key,
              className: 'rt-team-column',
              'data-column': column.key,
              'data-status': column.status || undefined,
              role: 'group',
              'aria-labelledby': headingId,
            },
              h40('div', { className: 'rt-team-column-head', id: headingId },
                h40('span', { className: 'rt-dot', style: { background: teamStatusDot(column.status || column.key) } }),
                h40('strong', null, column.label),
                h40('span', { className: 'rt-chip', title: t('team.tasks') }, String(column.tasks.length)),
              ),
              h40('div', { className: 'rt-team-column-body' },
                column.tasks.length === 0
                  ? h40('div', { className: 'rt-team-column-empty rt-dim' }, t('team.noTasksInColumn'))
                  : column.tasks.map(taskCard),
              ),
            )
          }),
        ),
    ),

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'chart' },
      h40('div', { className: 'rt-section-title' }, t('team.chart')),
      h40('div', { className: 'rt-dim rt-team-chart-hint' }, t('team.chartHint')),
      chartEmpty
        ? h40('div', { className: 'rt-team-empty', role: 'status' }, t('team.chartEmpty'))
        : h40('div', { className: 'rt-team-chart-wrap' },
          h40('svg', {
            className: 'rt-team-chart',
            viewBox: '0 0 ' + chartW + ' ' + chartH,
            preserveAspectRatio: 'xMidYMid meet',
            role: 'img',
            'aria-labelledby': chartTitleId,
            'aria-describedby': chartDescId,
            'data-rt-team': 'bubbles',
          },
            h40('title', { id: chartTitleId }, t('team.chartAria', { n: filteredTasks.length })),
            h40('desc', { id: chartDescId }, t('team.chartHint')),
            chartRows.map(function (column, index) {
              var top = padT + index * rowH
              return h40('g', { key: 'row-' + column.key },
                h40('line', {
                  x1: padL, y1: top, x2: chartW - padR, y2: top,
                  stroke: 'var(--dsw-alias-border-l1,#30343b)', strokeWidth: 1,
                }),
                h40('text', {
                  x: padL - 7, y: top + rowH / 2 + 3, textAnchor: 'end',
                  fontSize: 11.5, fill: 'var(--dsw-alias-label-secondary,#9aa0aa)',
                }, t(column.label)),
              )
            }),
            h40('line', {
              x1: padL, y1: padT + chartRows.length * rowH, x2: chartW - padR, y2: padT + chartRows.length * rowH,
              stroke: 'var(--dsw-alias-border-l2,#30343b)', strokeWidth: 1,
            }),
            [0, 0.5, 1].map(function (fraction, index) {
              var x = padL + plotW * fraction
              var value = maxDuration * fraction * fraction
              return h40('g', { key: 'tick-' + index },
                h40('line', { x1: x, y1: padT, x2: x, y2: padT + chartRows.length * rowH, stroke: 'var(--dsw-alias-border-l1,#30343b)', strokeDasharray: '2 4' }),
                h40('text', {
                  x: x, y: chartH - 10, textAnchor: index === 0 ? 'start' : index === 2 ? 'end' : 'middle',
                  fontSize: 11.5, fill: 'var(--dsw-alias-label-secondary,#9aa0aa)',
                }, index === 0 ? '0' : teamShortDuration(value)),
              )
            }),
            h40('text', {
              x: padL, y: 11, textAnchor: 'start',
              fontSize: 11.5, fill: 'var(--dsw-alias-label-tertiary,#858e9d)',
            }, t('team.chartY')),
            h40('text', {
              x: chartW - padR, y: 11, textAnchor: 'end',
              fontSize: 11.5, fill: 'var(--dsw-alias-label-tertiary,#858e9d)',
            }, t('team.chartX')),
            filteredTasks.map(function (task) {
              var meta = metaOf(task)
              var cx = chartX(meta.duration)
              var cy = chartY(task)
              var radius = chartRadius(task)
              var pointLabel = chartPointLabel(task)
              return h40('g', {
                key: 'bubble-' + task.id,
                className: 'rt-team-bubble',
                'data-status': meta.status,
                'data-stuck': meta.stuck ? 'true' : 'false',
                'data-blocked-deps': meta.blockedDeps ? 'true' : 'false',
                'data-long': meta.longRunning ? 'true' : 'false',
                role: 'button',
                tabIndex: 0,
                'aria-label': pointLabel,
                onClick: function () { selectTask(task) },
                onKeyDown: function (event) { selectFromKey(task, event) },
              },
                h40('title', null, pointLabel),
                (meta.stuck || meta.blockedDeps) ? h40('circle', {
                  cx: cx, cy: cy, r: radius + 2.5, fill: 'none',
                  stroke: 'var(--dsw-alias-state-warn-primary,#e0a030)',
                  strokeWidth: 1.2, strokeDasharray: '2 2',
                }) : null,
                h40('circle', {
                  cx: cx, cy: cy, r: radius,
                  fill: teamStatusDot(meta.status), fillOpacity: 0.72,
                  stroke: teamStatusDot(meta.status), strokeWidth: 1.2,
                }),
                (meta.stuck || meta.longRunning) ? h40('text', {
                  x: cx > chartW - padR - 66 ? cx - radius - 3 : cx + radius + 3,
                  y: cy + 3,
                  textAnchor: cx > chartW - padR - 66 ? 'end' : 'start',
                  fontSize: 11.5,
                  fill: meta.stuck ? 'var(--dsw-alias-state-warn-primary,#e0a030)' : 'var(--dsw-alias-label-secondary,#9aa0aa)',
                }, (meta.stuck ? '!' : '~') + String(task.id)) : null,
              )
            }),
          ),
          h40('div', { className: 'rt-team-chart-legend', 'data-rt-team': 'chart-legend' },
            h40('span', { className: 'rt-dim' }, t('team.chartLegend')),
            chartRows.map(function (column) {
              return h40('span', { key: 'legend-' + column.key, className: 'rt-team-legend-item' },
                h40('span', { className: 'rt-team-legend-swatch', style: { background: teamStatusDot(column.status || column.key) } }),
                t(column.label))
            }),
            h40('span', { className: 'rt-team-legend-item' },
              h40('span', { className: 'rt-team-legend-swatch rt-team-legend-dashed' }),
              t('team.chartBlockedRing')),
            h40('span', { className: 'rt-team-legend-item' }, t('team.chartStuckMark')),
            h40('span', { className: 'rt-team-legend-item' }, t('team.chartLongMark')),
            h40('span', { className: 'rt-team-legend-item rt-dim' }, t('team.chartSize')),
          ),
        ),
    ),

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'attention' },
      h40('div', { className: 'rt-section-title' }, t('team.attention')),
      blockedTasks.length === 0
        ? h40('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t('team.noBlocked'))
        : h40('div', { className: 'rt-team-attention' }, blockedTasks.map(function (task) {
          var deps = unmetDependencies(task)
          var meta = metaOf(task)
          var reason = ''
          if (deps.length > 0) reason = dependencyLine(deps[0])
          else if (Array.isArray(task.blockedReasons) && task.blockedReasons.length > 0) reason = String(task.blockedReasons[0])
          else if (meta.status === 'in_progress') reason = t('team.runningFor', { duration: teamShortDuration(meta.duration) })
          return h40('div', { className: 'rt-team-attention-row', key: 'blocked-' + task.id },
            h40('span', { className: 'rt-dot', style: { background: teamStatusDot('blocked'), marginTop: 4 } }),
            h40('span', null,
              h40('strong', null, String(task.title || task.id)),
              reason ? h40('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, reason) : null,
            ),
          )
        })),
      readyTasks.length === 0
        ? h40('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 5 } }, t('team.noReady'))
        : h40('div', { className: 'rt-team-attention' },
          h40('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t('team.readyNow')),
          h40('div', { className: 'rt-team-wave-items' }, readyTasks.map(function (task) {
            return h40('span', { key: 'ready-' + task.id, className: 'rt-chip', title: task.title || task.id }, String(task.title || task.id))
          })),
        ),
    ),

    plan || hasPlan ? h40('div', { className: 'rt-team-section', 'data-rt-team': 'plan' },
      h40('div', { className: 'rt-section-title' }, t('team.planTitle')),
      plan && plan.objective ? h40('div', { className: 'rt-dim' }, plan.objective) : null,
      !plan ? h40('div', { className: 'rt-dim' }, t('team.planMissing')) : null,
      h40('div', { className: 'rt-team-meta' },
        plan && plan.status ? h40('span', { className: 'rt-chip' }, String(plan.status)) : null,
        planSummary ? h40('span', { className: 'rt-chip' }, t('team.steps') + ': ' + planSummary.total) : null,
        planSummary ? h40('span', { className: 'rt-chip' }, t('team.status.done') + ': ' + planSummary.done) : null,
        planSummary ? h40('span', { className: 'rt-chip' }, t('team.status.in_progress') + ': ' + planSummary.in_progress) : null,
        planSummary ? h40('span', { className: 'rt-chip' }, t('team.status.blocked') + ': ' + planSummary.blocked) : null,
        plan && plan.createdAt ? h40('span', { className: 'rt-dim' }, t('team.created') + ' ' + RT.fmt.time(plan.createdAt)) : null,
      ),
      plan && plan.percent !== undefined ? h40('div', { className: 'rt-team-budget' },
        h40('span', null, t('team.steps')),
        h40(RT.Progress, { value: plan.percent, title: String(plan.percent) + '%' }),
        h40('span', null, String(plan.percent) + '%'),
      ) : null,
      !budgets.length ? h40('div', { className: 'rt-dim', style: { marginTop: 5 } }, t('team.budgetUnlimited')) : null,
    ) : h40('div', { className: 'rt-team-section' },
      h40('div', { className: 'rt-section-title' }, t('team.planTitle')),
      h40('div', { className: 'rt-dim' }, t('team.planMissing')),
    ),

    budgets.length > 0 ? h40('div', { className: 'rt-team-section', 'data-rt-team': 'budget' },
      h40('div', { className: 'rt-section-title' }, t('team.budget')),
      h40('div', { className: 'rt-team-budgets' }, budgets.map(function (row) {
        return h40('div', { className: 'rt-team-budget', key: row.key },
          h40('span', null, t('team.budget.' + row.key)),
          h40(RT.Progress, {
            value: row.percent,
            title: (row.left === null ? t('team.budgetUnlimited') : t('team.budgetLeft', { left: row.left, total: row.max })),
          }),
          h40('span', null, row.max === null ? String(row.used) : t('team.budgetLeft', { left: row.left, total: row.max })),
        )
      })),
    ) : null,

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'roles' },
      h40('div', { className: 'rt-section-title' }, t('team.roles')),
      roles.length === 0
        ? h40('div', { className: 'rt-dim' }, t('team.rolesEmpty'))
        : h40('div', { className: 'rt-team-cards' }, roles.map(function (role) {
          var assignments = roleAssignments(role.id)
          return h40('div', { key: role.id, className: 'rt-team-card', 'data-rt-team': 'role' },
            h40('div', { className: 'rt-team-card-head' },
              h40('strong', { title: role.title || role.id }, role.title || role.id),
              role.phase ? h40('span', { className: 'rt-chip' }, t('phase.' + role.phase)) : null,
            ),
            role.objective ? h40('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, role.objective) : null,
            h40('div', { className: 'rt-team-meta' },
              h40('span', { className: 'rt-chip', title: t('team.owner') }, t('team.owner') + ': ' + (assignments.length ? assignments.join(', ') : t('team.unassigned'))),
            ),
          )
        })),
    ),

    selectedTask ? h40('div', { className: 'rt-team-section', 'data-rt-team': 'editor' },
      h40('div', { className: 'rt-section-title' }, t('team.update') + ': ' + (selectedTask.title || selectedTask.id)),
      h40('div', { className: 'rt-team-editor' },
        h40('div', { className: 'rt-row' },
          h40(RT.Select, {
            value: teamStatusKey(statusDraft),
            'aria-label': t('team.status'),
            onChange: function (event) { setStatusDraft(event.target.value) },
          }, (function () {
            var current = teamStatusKey(selectedTask.status)
            var allowed = [current].concat(teamStatusTransitions[current] || [])
            return teamStatusOrder.filter(function (status) {
              return status !== 'ready' && allowed.indexOf(status) >= 0
            })
          })().map(function (status) {
            return h40('option', { key: status, value: status }, t('team.status.' + status))
          })),
          h40(RT.Btn, {
            size: 'sm',
            disabled: pending,
            ariaLabel: t('team.update'),
            onClick: updateTask,
          }, t('team.update')),
        ),
        h40('div', { className: 'rt-row' },
          h40(RT.Input, {
            value: ownerDraft,
            placeholder: t('team.agentPlaceholder'),
            'aria-label': t('team.agent'),
            onChange: function (event) { setOwnerDraft(event.target.value) },
          }),
          h40(RT.Btn, { size: 'sm', disabled: pending, ariaLabel: t('team.reassign'), onClick: reassign }, t('team.reassign')),
          h40(RT.Btn, { size: 'sm', disabled: pending, ariaLabel: t('team.handoff'), onClick: handoff }, t('team.handoff')),
        ),
        h40('div', { className: 'rt-row' },
          h40(RT.Input, {
            value: focusDraft,
            placeholder: t('team.agentsPlaceholder'),
            'aria-label': t('team.focus'),
            onChange: function (event) { setFocusDraft(event.target.value) },
          }),
          h40(RT.Btn, { size: 'sm', disabled: pending, ariaLabel: t('team.focusOn'), onClick: focusAgents }, t('team.focusOn')),
        ),
        h40('div', { className: 'rt-row' },
          h40(RT.Input, {
            value: reasonDraft,
            placeholder: t('team.reasonPlaceholder'),
            'aria-label': t('team.reason'),
            onChange: function (event) { setReasonDraft(event.target.value) },
          }),
        ),
        h40('div', { className: 'rt-team-actions' },
          h40(RT.Btn, { size: 'sm', disabled: pending || teamStatusKey(selectedTask.status) !== 'review', ariaLabel: t('team.completeTask'), onClick: completeTask }, t('team.completeTask')),
        ),
      ),
    ) : h40('div', { className: 'rt-team-section' },
      h40('div', { className: 'rt-dim' }, t('team.selectTask')),
    ),

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'critic' },
      h40('div', { className: 'rt-section-title' }, t('team.critic')),
      h40('div', { className: 'rt-row', style: { flexWrap: 'wrap', gap: 6 } },
        critic.verdict === 'none'
          ? h40('span', { className: 'rt-dim' }, t('team.critic.none'))
          : h40(RT.Badge, { tone: critic.verdict === 'block' ? 'danger' : critic.verdict === 'warn' ? 'neutral' : 'default' },
            t('team.criticVerdict') + ': ' + (critic.verdict === 'block' ? t('team.critic.fail') : critic.verdict === 'warn' ? t('team.critic.warn') : t('team.critic.pass'))),
        h40('span', { className: 'rt-spacer' }),
        h40(RT.Btn, {
          size: 'sm',
          disabled: pending,
          ariaLabel: t('team.runCritic'),
          title: t('team.criticHelpBody'),
          'data-rt-team': 'run-critic',
          onClick: runCritic,
        }, t('team.runCritic')),
      ),
      h40('details', { className: 'rt-team-help', 'data-rt-team': 'critic-help' },
        h40('summary', null, h40(RT.Icon, { name: 'book', size: 11 }), t('team.criticHelp')),
        h40('div', { className: 'rt-team-help-body' },
          t('team.criticHelpBody'),
          h40('div', { style: { marginTop: 4 } }, t('team.criticHelpRun')),
        ),
      ),
      critic.checks.length > 0 ? h40('div', { className: 'rt-team-critic' },
        h40('div', { className: 'rt-dim' }, t('team.criticChecks') + ': ' + critic.checks.length),
        h40('div', { className: 'rt-team-checks' }, critic.checks.map(function (check) {
          return h40('div', { key: check.id, className: 'rt-team-check' },
            h40('span', { className: 'rt-dot', style: { background: check.status === 'fail' || check.status === 'block' ? 'var(--dsw-alias-state-error-primary,#e5484d)' : check.status === 'warn' ? 'var(--dsw-alias-state-warn-primary,#e0a030)' : 'var(--dsw-alias-state-success-primary,#2f9e6b)' } }),
            h40('span', { style: { minWidth: 0, wordBreak: 'break-word' } }, check.detail || check.id),
            h40(RT.Badge, { tone: teamCheckTone(check.status) }, check.status),
          )
        })),
      ) : null,
    ),

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'prompt' },
      h40('div', { className: 'rt-section-title' }, t('team.prompt')),
      promptText
        ? h40('pre', { className: 'rt-code rt-team-prompt', 'data-rt-team': 'prompt-text' }, promptText)
        : h40('div', { className: 'rt-dim' }, t('team.selectTask')),
      h40('div', { className: 'rt-team-actions' },
        h40(RT.Btn, { size: 'sm', variant: 'ghost', disabled: pending, ariaLabel: t('team.copyPrompt'), onClick: copyPrompt }, t('team.copyPrompt')),
        h40(RT.Btn, { size: 'sm', variant: 'ghost', disabled: pending, ariaLabel: t('team.downloadPrompt'), onClick: downloadPrompt }, t('team.downloadPrompt')),
      ),
    ),

    notice ? h40('div', { className: 'rt-ok', role: 'status' }, notice) : null,
    /* Errors are shown verbatim: a truncated host message hides the failing
       gate or dependency the operator has to act on. */
    error ? h40('div', { className: 'rt-err rt-team-err', role: 'alert', title: t('team.errorFull'), style: { padding: '0 10px 10px' } }, String(error)) : null,
  )
}

/* ===== 45-osint.js ===== */
/* OSINT results */
/* Read-only intelligence dashboard for the OSINT tab. It renders only data that
   is already in the snapshot:
     - explicit snapshot.osint.results/enrichments entries,
     - OSINT fact nodes (merged per target, preserving every source/timestamp),
     - discovered asset nodes (marked NEW, never invented).
   Nothing is fetched here and an absent field stays absent. Plain function
   declarations only, like the other client fragments. */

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
var OSINT_SORT_KEYS = ['updated', 'target', 'kind', 'country', 'asn', 'sources', 'relations'];
var OSINT_PAGE_LIMIT = 250;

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
      if (typeof entry === 'object') return String(entry.value || entry.name || entry.host || entry.domain || entry.ip || '');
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

function osintConfidenceValue(value) {
  var number = Number(value);
  if (isNaN(number)) return -1;
  if (number > 0 && number <= 1) return number * 100;
  return number;
}

function osintAsnText(value) {
  if (value === null || value === undefined || value === '') return '';
  var text = String(value).trim();
  if (/^\d+$/.test(text)) return 'AS' + text;
  if (/^as\d+$/i.test(text)) return 'AS' + text.slice(2);
  return text;
}

var OSINT_SOURCE_LABEL = {
  crtsh: 'crt.sh',
  certspotter: 'Cert Spotter',
  'shodan-internetdb': 'Shodan InternetDB',
  internetdb: 'Shodan InternetDB',
  'ipwho.is': 'ipwho.is',
  ipwhois: 'ipwho.is',
  rpki: 'RPKI'
};

function osintSourceKey(name) {
  var text = String(name || '').trim().toLowerCase().replace(/[^a-z0-9]+/g, '');
  if (text === 'crtsh') return 'crtsh';
  if (text === 'certspotter') return 'certspotter';
  if (text === 'shodaninternetdb' || text === 'internetdb') return 'shodan-internetdb';
  if (text === 'ipwhois') return 'ipwho.is';
  return text || String(name || '').trim().toLowerCase();
}

function osintSourceLabel(name) {
  var key = osintSourceKey(name);
  return OSINT_SOURCE_LABEL[key] || String(name || '').trim();
}

function osintGroupedSources(sources) {
  var map = {};
  var order = [];
  (sources || []).forEach(function (source) {
    var key = osintSourceKey(source.name);
    if (!map[key]) {
      map[key] = { key: key, name: osintSourceLabel(source.name), url: source.url || '', times: [], lastAt: null };
      order.push(key);
    }
    var entry = map[key];
    if (!entry.url && source.url) entry.url = source.url;
    if (source.at) {
      if (entry.times.indexOf(source.at) < 0) entry.times.push(source.at);
      if (!entry.lastAt || osintTimeValue(source.at) > osintTimeValue(entry.lastAt)) entry.lastAt = source.at;
    }
  });
  return order.map(function (key) {
    var entry = map[key];
    entry.count = entry.times.length || 1;
    entry.times.sort(function (a, b) { return osintTimeValue(b) - osintTimeValue(a); });
    return entry;
  });
}

function osintSourceList(raw, fallbackAt) {
  var list = [];
  var seen = {};
  function add(name, url, at) {
    var raw = String(name || '').trim();
    if (!raw) return;
    var key = osintSourceKey(raw) + '|' + String(at || '');
    if (seen[key]) return;
    seen[key] = true;
    list.push({ name: osintSourceLabel(raw), url: osintSafeUrl(url), at: at || fallbackAt || null });
  }
  if (Array.isArray(raw)) {
    raw.forEach(function (entry) {
      if (entry === null || entry === undefined) return;
      if (typeof entry === 'string') add(entry, '', fallbackAt);
      else if (typeof entry === 'object') add(entry.name || entry.service || entry.id || entry.source, entry.url || entry.href || entry.docs, entry.at || entry.time || entry.updatedAt);
    });
  } else if (typeof raw === 'string') {
    add(raw, '', fallbackAt);
  } else if (raw && typeof raw === 'object') {
    Object.keys(raw).forEach(function (name) {
      var entry = raw[name];
      if (entry && typeof entry === 'object') add(entry.name || name, entry.url || entry.docs, entry.at || fallbackAt);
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

function osintPorts(raw) {
  var source = raw && (raw.ports || raw.openPorts || raw.open_ports);
  if (source === undefined && raw && raw.data && typeof raw.data === 'object') source = raw.data.ports;
  if (source === undefined && raw && raw.meta && typeof raw.meta === 'object') source = raw.meta.ports;
  var out = [];
  var seen = {};
  if (!Array.isArray(source)) {
    if (source !== undefined && source !== null && source !== '') osintList(source).forEach(function (entry) {
      var number = Number(entry);
      if (Number.isInteger(number) && number >= 0 && number <= 65535 && !seen[number]) {
        seen[number] = true;
        out.push({ port: number, sources: [] });
      }
    });
    return out;
  }
  source.forEach(function (entry) {
    if (entry === null || entry === undefined) return;
    var number = Number(entry && typeof entry === 'object' ? (entry.port !== undefined ? entry.port : entry.value) : entry);
    if (!Number.isInteger(number) || number < 0 || number > 65535 || seen[number]) return;
    seen[number] = true;
    out.push({
      port: number,
      sources: entry && typeof entry === 'object' ? osintList(entry.sources || entry.source) : []
    });
  });
  return out.sort(function (a, b) { return a.port - b.port; });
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

function osintEvidenceIds(raw) {
  var out = [];
  function add(value) {
    if (value === null || value === undefined) return;
    if (Array.isArray(value)) { value.forEach(add); return; }
    if (typeof value === 'object') { add(value.id || value.evidenceId || value.value); return; }
    var text = String(value).trim();
    if (text && out.indexOf(text) < 0) out.push(text);
  }
  if (raw && typeof raw === 'object') {
    add(raw.evidenceIds);
    add(raw.evidenceId);
    add(raw.evidence);
    add(raw.evidenceRefs);
    if (raw.meta && typeof raw.meta === 'object') add(raw.meta.evidenceIds);
  }
  return out;
}

function osintFieldSources(raw) {
  var source = raw && (raw.fieldSources || (raw.data && raw.data.fieldSources) || (raw.meta && raw.meta.fieldSources));
  if (!source || typeof source !== 'object' || Array.isArray(source)) return {};
  var out = {};
  Object.keys(source).forEach(function (field) {
    var list = osintList(source[field]);
    if (list.length) out[field] = list;
  });
  return out;
}

/* One canonical result. Unknown keys stay in raw/meta; known keys are copied to
   the fields the dashboard and the detail modal use. */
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
  if (updatedAt === undefined) updatedAt = osintPick(meta, ['updatedAt', 'at', 'lastSeen']);
  var firstSeen = osintPick(raw, ['firstSeen', 'first_seen', 'createdAt', 'discoveredAt']);
  if (firstSeen === undefined) firstSeen = osintPick(meta, ['firstSeen', 'first_seen', 'discoveredAt']);
  var sources = osintSourceList(raw.sources, updatedAt);
  if (!sources.length && raw.source) sources = osintSourceList(raw.source, updatedAt);
  if (!sources.length && raw.service) sources = osintSourceList(raw.service, updatedAt);
  var confidence = osintPick(raw, ['confidence', 'score_confidence', 'certainty']);
  if (confidence === undefined) confidence = osintPick(meta, ['confidence']);
  var hostnames = osintList(osintPick(raw, ['hostnames', 'hostNames', 'hosts']) || osintPick(data, ['hostnames', 'hostNames', 'hosts']) || meta.hostnames);
  var domains = osintList(osintPick(raw, ['domains', 'domainNames']) || osintPick(data, ['domains', 'domainNames']) || meta.domains);
  var reputation = raw.reputation !== undefined ? raw.reputation : (data.reputation !== undefined ? data.reputation : meta.reputation);
  var origin = osintPick(raw, ['origin', 'discovery', 'discoveredBy']) || osintPick(meta, ['origin', 'discovery', 'discoveredBy']) || '';
  var item = {
    id: String(raw.id || raw.key || ('osint-' + index)),
    target: target,
    kind: kind,
    asn: osintPick(raw, ['asn']) || osintPick(data, ['asn']) || osintPick(meta, ['asn']),
    country: osintPick(raw, ['country', 'countryCode', 'country_code']) || osintPick(data, ['country', 'countryCode']) || osintPick(meta, ['country']) || osintPick(meta, ['countryCode']),
    isp: osintPick(raw, ['isp', 'org', 'organisation', 'organization', 'asnName']) || osintPick(data, ['isp', 'org', 'organisation', 'organization']) || osintPick(meta, ['org', 'isp', 'asName']),
    ptr: osintPick(raw, ['ptr', 'reverseDns', 'reverse_dns', 'hostname']) || osintPick(data, ['ptr', 'reverseDns', 'hostname']) || osintPick(meta, ['ptr', 'hostname']),
    hostnames: hostnames,
    domains: domains,
    reputation: reputation,
    sources: sources,
    confidence: confidence,
    updatedAt: updatedAt || null,
    firstSeen: firstSeen || null,
    status: osintPick(raw, ['status', 'state']) || osintPick(meta, ['status', 'state']),
    origin: String(origin || ''),
    attributes: osintAttributes(raw),
    ports: osintPorts(raw),
    factIds: Array.isArray(raw.factIds) ? raw.factIds.map(String) : (raw.id ? [String(raw.id)] : []),
    evidenceIds: osintEvidenceIds(raw),
    fieldSources: osintFieldSources(raw),
    relations: Array.isArray(raw.relations) ? raw.relations : (Array.isArray(raw.related) ? raw.related : []),
    newlyDiscovered: raw.newlyDiscovered === true || raw.isNew === true || meta.isNew === true || String(origin || '').toLowerCase() === 'discovered',
    raw: raw
  };
  if (Array.isArray(raw.hostnames) && !item.hostnames.length) item.hostnames = raw.hostnames.map(String);
  return item;
}

/* Merge a same-target observation into the canonical item. Every source keeps
   its own timestamp and URL; attributes, fact/evidence ids and ports are
   unioned instead of replacing earlier observations. */
function osintMergeInto(base, incoming) {
  if (!base || !incoming) return base;
  base.sources = (base.sources || []).slice();
  (incoming.sources || []).forEach(function (source) {
    var match = null;
    for (var i = 0; i < base.sources.length; i += 1) {
      if (osintSourceKey(base.sources[i].name) === osintSourceKey(source.name) && String(base.sources[i].at || '') === String(source.at || '')) {
        match = base.sources[i];
        break;
      }
    }
    if (!match) base.sources.push({ name: source.name, url: source.url, at: source.at || null });
    else if (!match.url && source.url) match.url = source.url;
  });

  base.attributes = (base.attributes || []).slice();
  var attrSeen = {};
  base.attributes.forEach(function (entry) { attrSeen[String(entry.label) + '|' + String(entry.value)] = true; });
  (incoming.attributes || []).forEach(function (entry) {
    var key = String(entry.label) + '|' + String(entry.value);
    if (!attrSeen[key]) { attrSeen[key] = true; base.attributes.push(entry); }
  });

  base.factIds = (base.factIds || []).slice();
  (incoming.factIds || []).forEach(function (id) { if (base.factIds.indexOf(id) < 0) base.factIds.push(id); });
  base.evidenceIds = (base.evidenceIds || []).slice();
  (incoming.evidenceIds || []).forEach(function (id) { if (base.evidenceIds.indexOf(id) < 0) base.evidenceIds.push(id); });

  base.ports = (base.ports || []).slice();
  (incoming.ports || []).forEach(function (port) {
    var found = base.ports.find(function (entry) { return entry.port === port.port; });
    if (!found) { base.ports.push({ port: port.port, sources: (port.sources || []).slice() }); return; }
    (port.sources || []).forEach(function (name) { if (found.sources.indexOf(name) < 0) found.sources.push(name); });
  });
  base.ports.sort(function (a, b) { return a.port - b.port; });

  if (osintTimeValue(incoming.updatedAt) > osintTimeValue(base.updatedAt)) base.updatedAt = incoming.updatedAt;
  if (incoming.firstSeen && (!base.firstSeen || osintTimeValue(incoming.firstSeen) < osintTimeValue(base.firstSeen))) base.firstSeen = incoming.firstSeen;
  if (osintConfidenceValue(incoming.confidence) > osintConfidenceValue(base.confidence)) base.confidence = incoming.confidence;
  ['asn', 'country', 'isp', 'ptr', 'status', 'origin'].forEach(function (field) {
    if ((base[field] === undefined || base[field] === null || base[field] === '') && incoming[field]) base[field] = incoming[field];
  });
  ['hostnames', 'domains'].forEach(function (field) {
    (incoming[field] || []).forEach(function (value) {
      if ((base[field] || []).indexOf(value) < 0) (base[field] = base[field] || []).push(value);
    });
  });
  if (!base.reputation && incoming.reputation) base.reputation = incoming.reputation;
  if (incoming.newlyDiscovered) base.newlyDiscovered = true;
  if (incoming.origin && !base.origin) base.origin = incoming.origin;
  if (incoming.fieldSources) {
    base.fieldSources = base.fieldSources || {};
    Object.keys(incoming.fieldSources).forEach(function (field) {
      var list = base.fieldSources[field] || (base.fieldSources[field] = []);
      incoming.fieldSources[field].forEach(function (name) { if (list.indexOf(name) < 0) list.push(name); });
    });
  }
  if (incoming.raw && incoming.raw !== base.raw) {
    base.rawList = base.rawList || [];
    if (base.rawList.length < 25) base.rawList.push(incoming.raw);
  }
  base.relationSeeds = (base.relationSeeds || []).concat(incoming.relations || []);
  return base;
}

function osintAddItem(items, byTarget, item) {
  if (!item) return;
  var key = String(item.target || '').trim().toLowerCase();
  if (!key) return;
  var existing = byTarget[key];
  if (!existing) {
    items.push(item);
    byTarget[key] = item;
    return;
  }
  osintMergeInto(existing, item);
}

function osintGroupFacts(facts, fallbackKind) {
  var items = [];
  var byTarget = {};
  facts.forEach(function (fact, index) {
    osintAddItem(items, byTarget, osintNormalizeItem(fact, index, fallbackKind));
  });
  return items;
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
      firstSeen: node.createdAt,
      attributes: node.detail ? [{ label: node.title || 'Observation', value: node.detail }] : [],
      source: meta.service || (node.source === 'osint' ? 'OSINT' : ''),
      factIds: [node.id],
      evidenceIds: node.evidenceIds,
      origin: meta.origin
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
  }).sort(function (a, b) { return osintTimeValue(b.at) - osintTimeValue(a.at); }).slice(0, 20);
}

function osintSourceStats(items, lookups) {
  var map = {};
  var order = [];
  function ensure(name) {
    var label = String(name || '').trim();
    if (!label) return null;
    var key = osintSourceKey(label);
    if (!map[key]) {
      map[key] = {
        name: osintSourceLabel(label),
        targets: [],
        count: 0,
        ok: 0,
        failed: 0,
        lookups: 0,
        firstAt: null,
        lastAt: null,
        urls: []
      };
      order.push(key);
    }
    return map[key];
  }
  function touchTime(entry, at) {
    if (!at) return;
    if (!entry.firstAt || osintTimeValue(at) < osintTimeValue(entry.firstAt)) entry.firstAt = at;
    if (!entry.lastAt || osintTimeValue(at) > osintTimeValue(entry.lastAt)) entry.lastAt = at;
  }
  items.forEach(function (item) {
    (item.sources || []).forEach(function (source) {
      var entry = ensure(source.name);
      if (!entry) return;
      entry.count += 1;
      entry.ok += 1;
      if (entry.targets.indexOf(item.target) < 0) entry.targets.push(item.target);
      touchTime(entry, source.at || item.updatedAt);
      if (source.url && entry.urls.indexOf(source.url) < 0) entry.urls.push(source.url);
    });
  });
  (lookups || []).forEach(function (lookup) {
    var entry = ensure(lookup.service);
    if (!entry) return;
    entry.lookups += 1;
    if (lookup.ok) entry.ok += 1;
    else entry.failed += 1;
    touchTime(entry, lookup.at);
  });
  return order.map(function (key) {
    var entry = map[key];
    entry.targets.sort(function (a, b) { return String(a).localeCompare(String(b)); });
    entry.targetCount = entry.targets.length;
    entry.status = entry.failed && !entry.ok ? 'error' : (entry.failed ? 'partial' : (entry.count || entry.lookups ? 'ok' : 'idle'));
    entry.url = entry.urls[0] || '';
    return entry;
  }).sort(function (a, b) {
    if (b.count !== a.count) return b.count - a.count;
    return a.name.localeCompare(b.name);
  });
}

function osintRelations(item, snapshot) {
  if (!item) return [];
  var out = [];
  var seen = {};
  function add(node, via) {
    if (!node || !node.id) return;
    var id = String(node.id);
    if (node.type === 'asset' && node.asset && String(node.asset).toLowerCase() === String(item.target || '').toLowerCase()) return;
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
  var explicit = (item.relations || []).concat(item.relationSeeds || []);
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

function osintTargetMatches(item, node) {
  if (!item || !node) return false;
  var target = String(item.target || '').trim().toLowerCase();
  if (!target) return false;
  var meta = node.meta && typeof node.meta === 'object' ? node.meta : {};
  var candidates = [node.asset, node.title, meta.query, meta.host, meta.ip, meta.domain, meta.hostname, meta.asset];
  var hay = candidates.filter(Boolean).map(function (value) { return String(value).trim().toLowerCase(); });
  if (hay.some(function (value) { return value === target; })) return true;
  var isDomainish = /^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(target);
  if (!isDomainish && target.length >= 5 && hay.some(function (value) { return value.indexOf(target) >= 0; })) return true;
  if (isDomainish) {
    var hostMatch = hay.some(function (value) {
      return value === 'www.' + target || value === target.replace(/^www\./, '');
    });
    if (hostMatch) return true;
  }
  if (target.indexOf('://') >= 0) {
    var host = '';
    try { host = new URL(item.target).hostname.toLowerCase(); } catch (error) { host = ''; }
    if (host && hay.some(function (value) { return value === host || value.indexOf(host) >= 0; })) return true;
  }
  return false;
}

function osintEvidence(item, snapshot) {
  if (!item) return [];
  var out = [];
  var seen = {};
  var factIds = item.factIds || [];
  function add(entry) {
    if (!entry || typeof entry !== 'object') return;
    var id = String(entry.id || entry.evidenceId || '');
    if (!id || seen[id]) return;
    seen[id] = true;
    out.push({
      id: id,
      title: String(entry.title || entry.name || entry.label || id),
      kind: String(entry.kind || entry.type || 'evidence'),
      at: entry.at || entry.createdAt || entry.updatedAt || null,
      url: osintSafeUrl(entry.url || entry.href || entry.link),
      nodeId: entry.nodeId ? String(entry.nodeId) : ''
    });
  }
  var evidence = (snapshot && Array.isArray(snapshot.evidence)) ? snapshot.evidence : [];
  if (snapshot && snapshot.osint && Array.isArray(snapshot.osint.evidence)) evidence = evidence.concat(snapshot.osint.evidence);
  evidence.forEach(function (entry) {
    if (!entry || typeof entry !== 'object') return;
    var target = String(entry.asset || entry.target || entry.query || '').toLowerCase();
    var linked = factIds.some(function (id) { return String(entry.factId || entry.fact || entry.nodeId || '') === String(id); });
    var targetMatch = target && (target === String(item.target).toLowerCase() || target.indexOf(String(item.target).toLowerCase()) >= 0);
    if (linked || targetMatch || (entry.osint === true && targetMatch)) add(entry);
  });
  var nodes = (snapshot && snapshot.nodes) || [];
  nodes.forEach(function (node) {
    if (!node || node.type !== 'evidence') return;
    var meta = node.meta && typeof node.meta === 'object' ? node.meta : {};
    var linked = meta.factId && factIds.indexOf(String(meta.factId)) >= 0;
    if (linked || osintTargetMatches(item, node)) {
      add({ id: node.id, title: node.title, kind: node.kind || meta.kind, at: node.createdAt || node.updatedAt, url: meta.url, nodeId: node.id });
    }
  });
  (item.evidenceIds || []).forEach(function (id) {
    if (!seen[String(id)]) add({ id: String(id), title: String(id), kind: 'evidence' });
  });
  return out.slice(0, 25);
}

function osintRelationshipRows(items, snapshot) {
  var out = [];
  var index = {};
  items.forEach(function (item) {
    osintRelations(item, snapshot).forEach(function (relation) {
      var key = String(item.target).toLowerCase() + '|' + relation.type + '|' + relation.title.toLowerCase();
      if (index[key]) {
        index[key].count += 1;
        return;
      }
      var row = {
        key: key,
        from: item.target,
        fromId: item.id,
        kind: relation.type,
        to: relation.title,
        toId: relation.id,
        status: relation.status,
        count: 1
      };
      index[key] = row;
      out.push(row);
    });
  });
  out.sort(function (a, b) {
    var fromDiff = String(a.from).localeCompare(String(b.from));
    if (fromDiff !== 0) return fromDiff;
    return String(a.to).localeCompare(String(b.to));
  });
  return out;
}

function osintCountBy(items, pick) {
  var map = {};
  items.forEach(function (item) {
    var value = pick(item);
    if (!value) return;
    var key = String(value).trim();
    if (!key) return;
    map[key] = (map[key] || 0) + 1;
  });
  return Object.keys(map).map(function (key) { return { name: key, count: map[key] }; })
    .sort(function (a, b) { if (b.count !== a.count) return b.count - a.count; return a.name.localeCompare(b.name); });
}

function osintActivity(items) {
  var map = {};
  items.forEach(function (item) {
    var iso = item.updatedAt || item.firstSeen;
    if (!iso) return;
    var day = String(iso).slice(0, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return;
    map[day] = (map[day] || 0) + 1;
  });
  return Object.keys(map).sort().slice(-14).map(function (day) { return { day: day, count: map[day] }; });
}

function osintCollect(snapshot) {
  var s = snapshot && typeof snapshot === 'object' ? snapshot : {};
  var box = s.osint && typeof s.osint === 'object' ? s.osint : {};
  var explicit = [];
  [box.results, box.items, box.entries, box.findings, box.enrichments].forEach(function (candidate) {
    if (Array.isArray(candidate) && candidate.length) explicit = explicit.concat(candidate);
  });
  var explicitCount = explicit.length;
  var items = [];
  var byTarget = {};
  explicit.forEach(function (entry, index) {
    osintAddItem(items, byTarget, osintNormalizeItem(entry, index));
  });

  if (!items.length) {
    var artifacts = Array.isArray(s.artifacts) ? s.artifacts : [];
    var osintArtifacts = artifacts.filter(function (entry) {
      if (!entry || typeof entry !== 'object') return false;
      var source = String(entry.source || entry.origin || '').toLowerCase();
      var kind = String(entry.kind || entry.type || '').toLowerCase();
      return source.indexOf('osint') >= 0 || kind === 'osint' || entry.osint === true;
    });
    osintArtifacts.forEach(function (entry, index) {
      osintAddItem(items, byTarget, osintNormalizeItem(entry, index));
    });
  }

  // Same-target facts merge provenance into the explicit result instead of
  // replacing it or appearing as a duplicate row.
  osintFactItems(s).forEach(function (fact, index) {
    osintAddItem(items, byTarget, osintNormalizeItem(fact, index));
  });

  // Discovered asset nodes: mark matching OSINT rows NEW and add assets that
  // OSINT never reported (they are still real graph assets, not inventions).
  var assetNodes = Array.isArray(s.nodes) ? s.nodes.filter(function (node) { return node && node.type === 'asset'; }) : [];
  assetNodes.forEach(function (node, index) {
    var value = String(node.asset || node.title || '').trim();
    if (!value) return;
    var meta = node.meta && typeof node.meta === 'object' ? node.meta : {};
    var discovered = meta.origin === 'discovered' || node.isNew === true || meta.isNew === true || meta.discovered === true;
    var existing = byTarget[value.toLowerCase()];
    if (existing) {
      if (discovered) existing.newlyDiscovered = true;
      if (meta.source) {
        var hasSource = (existing.sources || []).some(function (entry) { return entry.name === meta.source; });
        if (!hasSource) existing.sources = (existing.sources || []).concat([{ name: meta.source, url: osintSafeUrl(meta.url), at: node.lastSeen || node.createdAt || null }]);
      }
      if (!existing.origin && meta.origin) existing.origin = String(meta.origin);
      if (!existing.firstSeen && (meta.firstSeen || node.createdAt)) existing.firstSeen = meta.firstSeen || node.createdAt;
      return;
    }
    var item = osintNormalizeItem({
      id: 'asset-' + (node.id || index),
      asset: value,
      kind: meta.kind || 'hostname',
      source: meta.source || 'asset',
      updatedAt: node.lastSeen || node.createdAt,
      firstSeen: meta.firstSeen || node.createdAt,
      origin: meta.origin,
      status: node.status,
      isNew: discovered ? true : undefined,
      confidence: node.confidence
    }, index, 'hostname');
    if (item) osintAddItem(items, byTarget, item);
  });

  itemDedupe(items);
  items.sort(function (a, b) {
    var kindDiff = (OSINT_KIND_ORDER[a.kind] === undefined ? 9 : OSINT_KIND_ORDER[a.kind]) - (OSINT_KIND_ORDER[b.kind] === undefined ? 9 : OSINT_KIND_ORDER[b.kind]);
    if (kindDiff !== 0) return kindDiff;
    var timeDiff = osintTimeValue(b.updatedAt) - osintTimeValue(a.updatedAt);
    if (timeDiff !== 0) return timeDiff;
    return String(a.target).localeCompare(String(b.target));
  });
  if (items.length > OSINT_PAGE_LIMIT) items = items.slice(0, OSINT_PAGE_LIMIT);

  var lastLookups = osintNormalizeLookups(box);
  var sourceStats = osintSourceStats(items, lastLookups);
  var relations = osintRelationshipRows(items, s);
  var kinds = osintCountBy(items, function (item) { return item.kind; });
  var countries = osintCountBy(items, function (item) { return item.country ? String(item.country).toUpperCase() : ''; });
  var asns = osintCountBy(items, function (item) { return osintAsnText(item.asn); });
  var newItems = items.filter(function (item) { return item.newlyDiscovered; });
  var facts = 0;
  var latest = 0;
  items.forEach(function (item) {
    facts += (item.factIds || []).length || 1;
    latest = Math.max(latest, osintTimeValue(item.updatedAt), osintTimeValue(item.firstSeen));
  });
  var kindCounts = { all: items.length };
  OSINT_KINDS.forEach(function (kind) { kindCounts[kind] = 0; });
  items.forEach(function (item) {
    if (kindCounts[item.kind] === undefined) kindCounts[item.kind] = 0;
    kindCounts[item.kind] += 1;
  });

  return {
    items: items,
    lastLookups: lastLookups,
    services: Array.isArray(box.services) ? box.services : [],
    updatedAt: box.updatedAt || (latest ? new Date(latest).toISOString() : null),
    explicitCount: explicitCount,
    source: explicitCount ? 'results' : (items.length ? 'facts' : 'empty'),
    sources: sourceStats,
    relationships: relations,
    kinds: kinds,
    kindCounts: kindCounts,
    countries: countries,
    asns: asns,
    newDiscoveries: newItems,
    activity: osintActivity(items),
    metrics: {
      targets: items.length,
      facts: facts,
      sources: sourceStats.length,
      sourcesOk: sourceStats.filter(function (entry) { return entry.status === 'ok' || entry.status === 'partial'; }).length,
      relationships: relations.length,
      newDiscoveries: newItems.length,
      countries: countries.length,
      asns: asns.length
    }
  };
}

function itemDedupe(items) {
  var seen = {};
  for (var index = items.length - 1; index >= 0; index -= 1) {
    var item = items[index];
    var key = String(item.target).toLowerCase();
    if (seen[key]) { items.splice(index, 1); continue; }
    seen[key] = true;
  }
  return items;
}

/* ------------------------------------------------------------------ sort */

function osintSortValue(item, key, relationCount) {
  if (key === 'target') return String(item.target || '').toLowerCase();
  if (key === 'kind') return OSINT_KIND_ORDER[item.kind] === undefined ? 9 : OSINT_KIND_ORDER[item.kind];
  if (key === 'country') return String(item.country || '').toLowerCase();
  if (key === 'asn') {
    var number = parseInt(String(item.asn || '').replace(/^AS/i, ''), 10);
    return isNaN(number) ? -1 : number;
  }
  if (key === 'sources') return (item.sources || []).length;
  if (key === 'relations') return relationCount || 0;
  return osintTimeValue(item.updatedAt || item.firstSeen);
}

function osintSortItems(items, key, dir, relationCounts) {
  var list = items.slice();
  var sign = dir === 'asc' ? 1 : -1;
  list.sort(function (a, b) {
    var av = osintSortValue(a, key, relationCounts && relationCounts[a.id]);
    var bv = osintSortValue(b, key, relationCounts && relationCounts[b.id]);
    if (av < bv) return -1 * sign;
    if (av > bv) return 1 * sign;
    return String(a.target).localeCompare(String(b.target));
  });
  return list;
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

/* ------------------------------------------------------------- small views */

function OsintBarList(props) {
  var entries = props && props.entries || [];
  var lang = props && props.lang || 'en';
  var max = 0;
  entries.forEach(function (entry) { max = Math.max(max, entry.count); });
  if (!entries.length) return OsintH('div', { className: 'rt-osint-empty-note' }, props && props.empty || osintT(lang, 'osint.none', 'None recorded.'));
  return OsintH('div', { className: 'rt-osint-bars', role: 'list' },
    entries.map(function (entry) {
      var width = max ? Math.max(3, Math.round((entry.count / max) * 100)) : 0;
      return OsintH('div', { className: 'rt-osint-bar', role: 'listitem', key: 'bar-' + entry.name, title: entry.name + ' · ' + entry.count },
        OsintH('span', { className: 'rt-osint-bar-label' }, entry.name),
        OsintH('span', { className: 'rt-osint-bar-track', 'aria-hidden': 'true' },
          OsintH('span', { className: 'rt-osint-bar-fill', style: { width: width + '%', background: props.color || 'var(--rt-accent)' } })
        ),
        OsintH('b', { className: 'rt-osint-bar-count' }, String(entry.count))
      );
    })
  );
}

function OsintSparkline(props) {
  var entries = props && props.entries || [];
  var lang = props && props.lang || 'en';
  if (!entries.length) return null;
  var max = 0;
  entries.forEach(function (entry) { max = Math.max(max, entry.count); });
  return OsintH('div', { className: 'rt-osint-spark', role: 'img', 'aria-label': osintT(lang, 'osint.activity', 'Updates over time') },
    entries.map(function (entry) {
      var height = max ? Math.max(12, Math.round((entry.count / max) * 100)) : 12;
      return OsintH('span', {
        className: 'rt-osint-spark-bar',
        key: 'spark-' + entry.day,
        title: entry.day + ' · ' + entry.count,
        'data-day': entry.day,
        style: { height: height + '%' }
      });
    })
  );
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
  var evidence = osintEvidence(item, snapshot);
  var reputation = osintReputationEntries(item);
  var detailRows = [
    [osintT(lang, 'osint.target', 'Target'), item.target],
    [osintT(lang, 'osint.type', 'Type'), osintKindLabel(lang, item.kind)],
    [osintT(lang, 'osint.asn', 'ASN'), osintAsnText(item.asn)],
    [osintT(lang, 'osint.country', 'Country'), item.country],
    [osintT(lang, 'osint.isp', 'ISP / organisation'), item.isp],
    [osintT(lang, 'osint.ptr', 'Reverse DNS'), item.ptr],
    [osintT(lang, 'osint.status', 'Status'), item.status],
    [osintT(lang, 'osint.confidence', 'Confidence'), osintConfidence(item.confidence)],
    [osintT(lang, 'osint.firstSeen', 'First seen'), item.firstSeen ? osintTimeText(item.firstSeen) : ''],
    [osintT(lang, 'osint.updated', 'Updated'), item.updatedAt ? osintTimeText(item.updatedAt) : ''],
    [osintT(lang, 'osint.origin', 'Origin'), item.origin],
    [osintT(lang, 'osint.ports', 'Ports'), item.ports.length ? item.ports.map(function (port) { return String(port.port); }).join(', ') : '']
  ].filter(function (row) { return row[1] !== null && row[1] !== undefined && row[1] !== ''; });

  var groupedSources = osintGroupedSources(item.sources);
  var sourceRows = groupedSources.map(function (source, index) {
    return OsintH('div', { className: 'rt-osint-source', key: 'source-' + source.key },
      OsintH('span', { className: 'rt-osint-source-name' }, source.name),
      source.url ? OsintH('a', { href: source.url, target: '_blank', rel: 'noopener noreferrer' }, osintT(lang, 'osint.openSource', 'open')) : null,
      source.lastAt ? OsintH('span', { className: 'rt-osint-source-time' },
        osintTimeText(source.lastAt) + (source.count > 1 ? ' \u00b7 ' + source.count : '')) : null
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

  var evidenceRows = evidence.map(function (entry, index) {
    var content = [
      OsintH('span', { key: 'kind', className: 'rt-osint-rel-type' }, osintHumanize(entry.kind)),
      OsintH('span', { key: 'title', className: 'rt-osint-rel-title' }, entry.title),
      entry.at ? OsintH('span', { key: 'at', className: 'rt-osint-source-time' }, osintTimeText(entry.at)) : null,
      entry.url ? OsintH('a', { key: 'url', href: entry.url, target: '_blank', rel: 'noopener noreferrer' }, osintT(lang, 'osint.openSource', 'open')) : null
    ];
    if (entry.nodeId && typeof onOpenNode === 'function') {
      return OsintH('button', {
        key: 'ev-' + entry.id + '-' + index,
        type: 'button',
        className: 'rt-osint-rel',
        title: entry.title,
        onClick: function () { onOpenNode(entry.nodeId); }
      }, content);
    }
    return OsintH('div', { key: 'ev-' + entry.id + '-' + index, className: 'rt-osint-rel' }, content);
  });

  var rawText = '';
  try {
    rawText = JSON.stringify(item.raw, null, 2);
    if (rawText && rawText.length > 8000) rawText = rawText.slice(0, 8000) + '\u2026';
  } catch (error) {
    rawText = '\u2014';
  }

  var provenanceRows = Object.keys(item.fieldSources || {}).sort().map(function (field) {
    return OsintH('div', { className: 'rt-osint-attribute', key: 'prov-' + field },
      OsintH('span', { className: 'rt-osint-attribute-label' }, osintHumanize(field)),
      OsintH('span', { className: 'rt-osint-attribute-value' }, item.fieldSources[field].join(', '))
    );
  });

  var factChips = item.factIds.length ? OsintH('div', { className: 'rt-osint-chips', key: 'facts' },
    item.factIds.slice(0, 40).map(function (id) {
      return OsintH('span', { className: 'rt-osint-chip rt-osint-chip-strong', key: 'fact-' + id, title: id }, id);
    })
  ) : OsintH('div', { className: 'rt-osint-empty-note' }, osintT(lang, 'osint.noFactLinks', 'No linked fact node recorded.'));

  function section(key, title, children, extraClass) {
    return OsintH('div', { className: 'rt-osint-section' + (extraClass ? ' ' + extraClass : ''), key: key },
      OsintH('div', { className: 'rt-osint-section-title' }, title),
      children
    );
  }

  return OsintH('div', {
    className: 'rt-osint-modal',
    role: 'presentation',
    onMouseDown: function (event) {
      if (event && event.target === event.currentTarget && typeof onClose === 'function') onClose();
    }
  },
    OsintH('div', {
      className: 'rt-osint-modal-card',
      role: 'dialog',
      'aria-modal': 'true',
      'aria-labelledby': 'rt-osint-detail-title',
      'data-rt-osint-detail': item.id
    },
      OsintH('div', { className: 'rt-osint-detail-head', key: 'head' },
        OsintH('span', { className: 'rt-osint-kind', style: { '--rt-osint-kind': kindColor } },
          OsintH('i', { className: 'rt-osint-kind-dot', 'aria-hidden': 'true' }),
          osintKindLabel(lang, item.kind)
        ),
        item.newlyDiscovered ? OsintH('span', { className: 'rt-osint-new-badge' }, osintT(lang, 'osint.newBadge', 'NEW')) : null,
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
        OsintH('h2', { className: 'rt-osint-detail-target', id: 'rt-osint-detail-title', key: 'target' }, item.target),
        OsintH('div', { className: 'rt-osint-detail-meta', key: 'meta' },
          item.sources.length
            ? OsintH('span', null, osintCountText(lang, item.sources.length, 'osint.sourceOne', 'osint.sourceCount', '{n} source', '{n} sources'))
            : null,
          relations.length
            ? OsintH('span', null, osintCountText(lang, relations.length, 'osint.relationOne', 'osint.relationCount', '{n} connection', '{n} connections'))
            : null,
          evidence.length
            ? OsintH('span', null, osintCountText(lang, evidence.length, 'osint.evidenceOne', 'osint.evidenceCount', '{n} evidence item', '{n} evidence items'))
            : null
        ),
        detailRows.length ? section('identity', osintT(lang, 'osint.identity', 'Identity'),
          OsintH('div', { className: 'rt-osint-rows' }, detailRows.map(function (row, index) {
            return OsintH('div', { className: 'rt-osint-row', key: 'row-' + index },
              OsintH('span', { className: 'rt-osint-row-label' }, row[0]),
              OsintH('span', { className: 'rt-osint-row-value' }, String(row[1]))
            );
          }))
        ) : null,
        reputation.length ? section('reputation', osintT(lang, 'osint.reputation', 'Reputation'),
          OsintH('div', { className: 'rt-osint-rep-row' }, reputation.map(function (entry, index) {
            var tone = (entry.key === 'malware' && Number(entry.value) > 0) || (entry.key === 'blacklists' && Number(entry.value) > 0) ? 'danger' : '';
            return OsintH('span', { className: 'rt-osint-rep-item', key: 'rep-' + index, 'data-tone': tone || undefined },
              entry.label + ': ',
              OsintH('b', null, entry.value)
            );
          }))
        ) : null,
        section('sources', osintT(lang, 'osint.sources', 'Sources'),
          sourceRows.length ? OsintH('div', null, sourceRows) : OsintH('div', { className: 'rt-osint-empty-note' }, osintT(lang, 'osint.sourceEmpty', 'No source recorded.'))
        ),
        item.ports.length ? section('ports', osintT(lang, 'osint.ports', 'Ports'),
          OsintH('div', { className: 'rt-osint-chips' }, item.ports.map(function (port) {
            return OsintH('span', { className: 'rt-osint-chip', key: 'port-' + port.port, title: (port.sources || []).join(', ') },
              String(port.port) + (port.sources && port.sources.length ? ' · ' + port.sources.join(', ') : '')
            );
          }))
        ) : null,
        section('relations', osintT(lang, 'osint.relationships', 'Connections'),
          relationRows.length ? OsintH('div', null, relationRows) : OsintH('div', { className: 'rt-osint-empty-note' }, osintT(lang, 'osint.noRelationships', 'No graph connections for this target.'))
        ),
        section('evidence', osintT(lang, 'osint.evidenceLinks', 'Evidence'),
          evidenceRows.length ? OsintH('div', null, evidenceRows) : OsintH('div', { className: 'rt-osint-empty-note' }, osintT(lang, 'osint.noEvidence', 'No evidence linked to this target.'))
        ),
        section('facts', osintT(lang, 'osint.factLinks', 'Linked facts'), factChips),
        item.hostnames.length ? section('hostnames', osintT(lang, 'osint.hostnames', 'Hostnames'),
          OsintH('div', { className: 'rt-osint-chips' }, item.hostnames.slice(0, 40).map(function (host, index) {
            return OsintH('span', { className: 'rt-osint-chip', key: 'host-' + index }, host);
          }))
        ) : null,
        item.domains.length ? section('domains', osintT(lang, 'osint.domains', 'Domains'),
          OsintH('div', { className: 'rt-osint-chips' }, item.domains.slice(0, 40).map(function (domain, index) {
            return OsintH('span', { className: 'rt-osint-chip', key: 'domain-' + index }, domain);
          }))
        ) : null,
        item.attributes.length ? section('attributes', osintT(lang, 'osint.attributes', 'Attributes'),
          OsintH('div', null, item.attributes.slice(0, 100).map(function (attribute, index) {
            return OsintH('div', { className: 'rt-osint-attribute', key: 'attr-' + index },
              OsintH('span', { className: 'rt-osint-attribute-label' }, attribute.label),
              OsintH('span', { className: 'rt-osint-attribute-value' }, attribute.value)
            );
          }))
        ) : null,
        provenanceRows.length ? section('provenance', osintT(lang, 'osint.provenance', 'Field provenance'),
          OsintH('div', null, provenanceRows)
        ) : null,
        OsintH('details', { className: 'rt-osint-details', key: 'raw' },
          OsintH('summary', null, osintT(lang, 'osint.raw', 'Raw metadata')),
          OsintH('pre', { className: 'rt-osint-pre' }, rawText || '\u2014')
        ),
        onOpenServices ? OsintH('div', { className: 'rt-osint-section', key: 'services' },
          OsintH(RT.Btn, { size: 'sm', variant: 'ghost', onClick: onOpenServices }, osintT(lang, 'osint.openServices', 'OSINT services'))
        ) : null
      )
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
  var sourceState = OsintReact.useState('all');
  var sourceFilter = sourceState[0];
  var setSourceFilter = sourceState[1];
  var newState = OsintReact.useState(false);
  var newOnly = newState[0];
  var setNewOnly = newState[1];
  var sortState = OsintReact.useState({ key: 'updated', dir: 'desc' });
  var sort = sortState[0];
  var setSort = sortState[1];
  var selectedState = OsintReact.useState(null);
  var selectedId = selectedState[0];
  var setSelectedId = selectedState[1];
  var lastFocus = OsintReact.useRef(null);

  function openDetail(item) {
    lastFocus.current = typeof document !== 'undefined' ? document.activeElement : null;
    setSelectedId(item.id);
  }
  function closeDetail() {
    setSelectedId(null);
    var previous = lastFocus.current;
    if (previous && typeof previous.focus === 'function') {
      try { previous.focus(); } catch (error) { /* focus is best effort */ }
    }
  }

  var counts = model.kindCounts || { all: items.length };
  var kinds = OSINT_KINDS.filter(function (kind) { return counts[kind] > 0; });
  if (counts.target) kinds.push('target');

  var relationCounts = {};
  model.relationships.forEach(function (row) { relationCounts[row.fromId] = (relationCounts[row.fromId] || 0) + 1; });

  var sourceNames = model.sources.map(function (entry) { return entry.name; });
  var needle = String(search || '').trim().toLowerCase();
  var filtered = items.filter(function (item) {
    if (filter !== 'all' && item.kind !== filter) return false;
    if (sourceFilter !== 'all' && !(item.sources || []).some(function (source) { return source.name === sourceFilter; })) return false;
    if (newOnly && !item.newlyDiscovered) return false;
    if (!needle) return true;
    var hay = [item.target, item.kind, item.asn, osintAsnText(item.asn), item.country, item.isp, item.ptr, item.status, item.origin]
      .concat(item.hostnames || [], item.domains || [], (item.sources || []).map(function (source) { return source.name; }))
      .concat((item.attributes || []).map(function (attribute) { return attribute.label + ' ' + attribute.value; }));
    return hay.some(function (value) { return value !== null && value !== undefined && String(value).toLowerCase().indexOf(needle) >= 0; });
  });
  var sorted = osintSortItems(filtered, sort.key, sort.dir, relationCounts);
  var selected = null;
  for (var i = 0; i < items.length; i += 1) {
    if (items[i].id === selectedId) { selected = items[i]; break; }
  }

  function kindColor(kind) {
    return OSINT_KIND_COLOR[kind] || OSINT_KIND_COLOR.target;
  }

  function toggleSort(key) {
    setSort(function (current) {
      if (current.key === key) return { key: key, dir: current.dir === 'asc' ? 'desc' : 'asc' };
      return { key: key, dir: key === 'target' || key === 'country' ? 'asc' : 'desc' };
    });
  }

  function sortHeader(key, label, extraClass) {
    var active = sort.key === key;
    return OsintH('th', {
      key: 'th-' + key,
      className: extraClass || undefined,
      'aria-sort': active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none',
      scope: 'col'
    },
      OsintH('button', {
        type: 'button',
        className: 'rt-osint-sort' + (active ? ' rt-osint-sort-active' : ''),
        onClick: function () { toggleSort(key); },
        title: osintT(lang, 'osint.sortBy', 'Sort by') + ' ' + label
      }, label, active ? OsintH('span', { className: 'rt-osint-sort-arrow', 'aria-hidden': 'true' }, sort.dir === 'asc' ? ' \u2191' : ' \u2193') : null)
    );
  }

  if (!items.length) {
    return OsintH('div', { className: 'rt-osint', 'data-rt-osint': 'results', role: 'group', 'aria-label': osintT(lang, 'osint.results', 'OSINT results') },
      OsintH('div', { className: 'rt-osint-head', key: 'head' },
        OsintH('div', { className: 'rt-osint-head-main' },
          OsintH('div', { className: 'rt-osint-title' },
            OsintH(RT.Icon, { name: 'globe', size: 15 }),
            OsintH('span', null, osintT(lang, 'osint.dashboard', 'OSINT dashboard')),
            OsintH('span', { className: 'rt-osint-count' }, osintCountText(lang, 0, 'osint.resultsOne', 'osint.resultsCount', '{n} result', '{n} results'))
          ),
          OsintH('p', { className: 'rt-osint-subtitle' }, osintT(lang, 'osint.resultsSubtitle', 'IP, CIDR, domain and hostname intelligence collected for this engagement.'))
        ),
        OsintH('div', { className: 'rt-osint-head-actions', key: 'actions' },
          onReport ? OsintH(RT.Btn, { size: 'sm', variant: 'primary', onClick: onReport }, osintT(lang, 'osint.report', 'OSINT report')) : null,
          onOpenServices ? OsintH(RT.Btn, { size: 'sm', variant: 'primary', onClick: onOpenServices }, osintT(lang, 'osint.openServices', 'OSINT services')) : null,
          onReload ? OsintH(RT.Btn, { size: 'sm', onClick: onReload }, osintT(lang, 'common.refresh', 'Refresh')) : null
        )
      ),
      OsintH('div', { className: 'rt-osint-body', key: 'body' },
        OsintH('div', { className: 'rt-osint-scroll' },
          OsintH('div', { className: 'rt-osint-empty', key: 'empty' },
            OsintH('div', { className: 'rt-osint-empty-icon', key: 'icon' }, OsintH(RT.Icon, { name: 'globe', size: 22 })),
            OsintH('div', { className: 'rt-osint-empty-title', key: 'title' }, osintT(lang, 'osint.resultsEmpty', 'No OSINT results yet')),
            OsintH('p', { className: 'rt-osint-empty-hint', key: 'hint' },
              model.services.length
                ? osintT(lang, 'osint.resultsEmptyServicesHint', 'OSINT services are configured. Run a lookup from the OSINT services drawer; recorded IP, CIDR, domain and hostname facts appear here.')
                : osintT(lang, 'osint.resultsEmptyHint', 'Run pentest_osint for an in-scope target, or configure an OSINT service. Results are collected from the snapshot; nothing is pre-filled.')
            )
          )
        )
      )
    );
  }

  var filterButtons = [{ id: 'all', label: osintT(lang, 'osint.allKinds', 'All'), count: counts.all }].concat(kinds.map(function (kind) {
    return { id: kind, label: osintKindLabel(lang, kind), count: counts[kind] || 0 };
  }));

  function metricTile(key, label, value, hint) {
    return OsintH('div', { className: 'rt-osint-metric', key: 'metric-' + key, title: hint || undefined },
      OsintH('div', { className: 'rt-osint-metric-value' }, String(value)),
      OsintH('div', { className: 'rt-osint-metric-label' }, label)
    );
  }

  var metrics = OsintH('div', { className: 'rt-osint-metrics', key: 'metrics' },
    metricTile('targets', osintT(lang, 'osint.metricTargets', 'Targets'), model.metrics.targets),
    metricTile('facts', osintT(lang, 'osint.metricFacts', 'Fact records'), model.metrics.facts),
    metricTile('sources', osintT(lang, 'osint.metricSources', 'Sources'), model.metrics.sourcesOk + '/' + model.metrics.sources),
    metricTile('relations', osintT(lang, 'osint.metricRelations', 'Relations'), model.metrics.relationships),
    metricTile('new', osintT(lang, 'osint.metricNew', 'New assets'), model.metrics.newDiscoveries),
    metricTile('countries', osintT(lang, 'osint.metricCountries', 'Countries'), model.metrics.countries)
  );

  var panels = OsintH('div', { className: 'rt-osint-panels', key: 'panels' },
    OsintH('div', { className: 'rt-osint-panel', key: 'kinds' },
      OsintH('div', { className: 'rt-osint-panel-title' }, osintT(lang, 'osint.byKind', 'Results by type')),
      OsintH(OsintBarList, {
        entries: model.kinds,
        lang: lang,
        color: 'var(--rt-accent)'
      })
    ),
    OsintH('div', { className: 'rt-osint-panel', key: 'countries' },
      OsintH('div', { className: 'rt-osint-panel-title' }, osintT(lang, 'osint.topCountries', 'Top countries')),
      OsintH(OsintBarList, { entries: model.countries.slice(0, 6), lang: lang, color: 'var(--rt-fact)' })
    ),
    OsintH('div', { className: 'rt-osint-panel', key: 'asns' },
      OsintH('div', { className: 'rt-osint-panel-title' }, osintT(lang, 'osint.topAsns', 'Top ASNs')),
      OsintH(OsintBarList, { entries: model.asns.slice(0, 6), lang: lang, color: 'var(--rt-intent)' })
    ),
    OsintH('div', { className: 'rt-osint-panel', key: 'new' },
      OsintH('div', { className: 'rt-osint-panel-title' }, osintT(lang, 'osint.newDiscoveries', 'Newest discoveries')),
      model.newDiscoveries.length ? OsintH('div', { className: 'rt-osint-news' },
        model.newDiscoveries.slice(0, 6).map(function (item, index) {
          return OsintH('button', {
            type: 'button',
            className: 'rt-osint-news-row',
            key: 'news-' + item.id,
            onClick: function () { openDetail(item); },
            'data-rt-osint-new': item.id
          },
            OsintH('span', { className: 'rt-osint-new-badge' }, osintT(lang, 'osint.newBadge', 'NEW')),
            OsintH('span', { className: 'rt-osint-news-target' }, item.target),
            OsintH('span', { className: 'rt-osint-news-time' }, item.updatedAt ? osintTimeText(item.updatedAt) : '')
          );
        })
      ) : OsintH('div', { className: 'rt-osint-empty-note' }, osintT(lang, 'osint.noNewAssets', 'No newly discovered assets recorded.'))
    )
  );

  var activity = model.activity.length >= 2 ? OsintH('div', { className: 'rt-osint-activity', key: 'activity' },
    OsintH('span', { className: 'rt-osint-activity-label' }, osintT(lang, 'osint.activity', 'Updates over time')),
    OsintH(OsintSparkline, { entries: model.activity, lang: lang })
  ) : null;

  var targetRows = sorted.map(function (item) {
    var relationsForItem = relationCounts[item.id] || 0;
    return OsintH('tr', {
      key: 'row-' + item.id,
      className: 'rt-osint-table-row',
      'data-rt-osint-target': item.id,
      'data-new': item.newlyDiscovered ? 'true' : undefined
    },
      OsintH('td', { className: 'rt-osint-cell-target' },
        OsintH('button', {
          type: 'button',
          className: 'rt-osint-target-btn',
          onClick: function () { openDetail(item); },
          title: item.target,
          'aria-label': osintT(lang, 'osint.detailTitle', 'Open target details') + ': ' + item.target
        }, OsintH('span', { className: 'rt-osint-mono' }, item.target)),
        item.newlyDiscovered ? OsintH('span', { className: 'rt-osint-new-badge', key: 'new' }, osintT(lang, 'osint.newBadge', 'NEW')) : null
      ),
      OsintH('td', null, OsintH('span', { className: 'rt-osint-kind-chip', style: { '--rt-osint-kind': kindColor(item.kind) } }, osintKindLabel(lang, item.kind))),
      OsintH('td', { className: 'rt-osint-col-md' }, osintAsnText(item.asn) || '\u2014'),
      OsintH('td', { className: 'rt-osint-col-sm' }, item.country ? String(item.country).toUpperCase() : '\u2014'),
      OsintH('td', { className: 'rt-osint-col-lg' }, item.isp || '\u2014'),
      OsintH('td', { className: 'rt-osint-col-lg' },
        (item.sources || []).length
          ? OsintH('span', { className: 'rt-osint-source-count', title: (item.sources || []).map(function (source) { return source.name; }).join(', ') },
            osintCountText(lang, item.sources.length, 'osint.sourceOne', 'osint.sourceCount', '{n} source', '{n} sources'))
          : '\u2014'
      ),
      OsintH('td', { className: 'rt-osint-col-sm' }, relationsForItem ? String(relationsForItem) : '\u2014'),
      OsintH('td', { className: 'rt-osint-col-md rt-osint-nowrap' }, item.updatedAt ? osintTimeText(item.updatedAt) : '\u2014')
    );
  });

  var targetTable = OsintH('section', { className: 'rt-osint-block', key: 'targets' },
    OsintH('header', { className: 'rt-osint-block-head' },
      OsintH('h3', { className: 'rt-osint-block-title' }, osintT(lang, 'osint.allTargets', 'All targets')),
      OsintH('span', { className: 'rt-osint-block-note' },
        osintT(lang, 'osint.showing', 'Showing') + ' ' + sorted.length + ' / ' + items.length)
    ),
    OsintH('div', { className: 'rt-osint-tablewrap' },
      OsintH('table', { className: 'rt-osint-table' },
        OsintH('caption', { className: 'rt-sr-only' }, osintT(lang, 'osint.targetTable', 'OSINT targets with ASN, country, ISP, sources and last update.')),
        OsintH('thead', null,
          OsintH('tr', null,
            sortHeader('target', osintT(lang, 'osint.target', 'Target')),
            sortHeader('kind', osintT(lang, 'osint.type', 'Type')),
            sortHeader('asn', osintT(lang, 'osint.asn', 'ASN'), 'rt-osint-col-md'),
            sortHeader('country', osintT(lang, 'osint.country', 'Country'), 'rt-osint-col-sm'),
            OsintH('th', { key: 'th-isp', scope: 'col', className: 'rt-osint-col-lg' }, osintT(lang, 'osint.ispShort', 'ISP')),
            sortHeader('sources', osintT(lang, 'osint.sources', 'Sources'), 'rt-osint-col-lg'),
            sortHeader('relations', osintT(lang, 'osint.relations', 'Relations'), 'rt-osint-col-sm'),
            sortHeader('updated', osintT(lang, 'osint.updated', 'Updated'), 'rt-osint-nowrap')
          )
        ),
        OsintH('tbody', null, targetRows)
      )
    )
  );

  var sourceRows = model.sources.map(function (source) {
    var statusLabel = source.status === 'ok'
      ? osintT(lang, 'osint.ok', 'ok')
      : (source.status === 'partial' ? osintT(lang, 'osint.partial', 'partial') : (source.status === 'error' ? osintT(lang, 'osint.failed', 'failed') : osintT(lang, 'osint.idle', 'idle')));
    return OsintH('tr', { key: 'source-' + source.name, 'data-rt-osint-source': source.name },
      OsintH('td', null, source.url
        ? OsintH('a', { href: source.url, target: '_blank', rel: 'noopener noreferrer' }, source.name)
        : source.name),
      OsintH('td', null, OsintH('span', { className: 'rt-osint-status', 'data-status': source.status }, statusLabel)),
      OsintH('td', { className: 'rt-osint-nowrap' }, String(source.targetCount)),
      OsintH('td', { className: 'rt-osint-col-sm' }, source.lookups ? String(source.lookups) : '\u2014'),
      OsintH('td', { className: 'rt-osint-col-md rt-osint-nowrap' }, source.lastAt ? osintTimeText(source.lastAt) : '\u2014')
    );
  });

  var sourceTable = OsintH('section', { className: 'rt-osint-block', key: 'sources' },
    OsintH('header', { className: 'rt-osint-block-head' },
      OsintH('h3', { className: 'rt-osint-block-title' }, osintT(lang, 'osint.sourceTable', 'Sources')),
      OsintH('span', { className: 'rt-osint-block-note' }, osintCountText(lang, model.sources.length, 'osint.sourceOne', 'osint.sourceCount', '{n} source', '{n} sources'))
    ),
    OsintH('div', { className: 'rt-osint-tablewrap' },
      OsintH('table', { className: 'rt-osint-table' },
        OsintH('caption', { className: 'rt-sr-only' }, osintT(lang, 'osint.sourceTableCaption', 'Recorded sources with status and last observation time.')),
        OsintH('thead', null,
          OsintH('tr', null,
            OsintH('th', { scope: 'col' }, osintT(lang, 'osint.source', 'Source')),
            OsintH('th', { scope: 'col' }, osintT(lang, 'osint.status', 'Status')),
            OsintH('th', { scope: 'col' }, osintT(lang, 'osint.targetsSeen', 'Targets')),
            OsintH('th', { scope: 'col', className: 'rt-osint-col-sm' }, osintT(lang, 'osint.lookupsShort', 'Lookups')),
            OsintH('th', { scope: 'col', className: 'rt-osint-col-md' }, osintT(lang, 'osint.lastSeen', 'Last seen'))
          )
        ),
        OsintH('tbody', null, sourceRows)
      )
    )
  );

  var relationRows = model.relationships.slice(0, 60).map(function (row) {
    return OsintH('tr', { key: 'rel-' + row.key },
      OsintH('td', null, row.from),
      OsintH('td', null, osintRelationLabel(lang, row.kind)),
      OsintH('td', null, row.toId && typeof onOpenNode === 'function'
        ? OsintH('button', { type: 'button', className: 'rt-osint-link', onClick: function () { onOpenNode(row.toId); } }, row.to)
        : row.to)
    );
  });

  var relationTable = model.relationships.length ? OsintH('section', { className: 'rt-osint-block', key: 'relations' },
    OsintH('header', { className: 'rt-osint-block-head' },
      OsintH('h3', { className: 'rt-osint-block-title' }, osintT(lang, 'osint.relationshipTable', 'Relationships')),
      OsintH('span', { className: 'rt-osint-block-note' },
        osintT(lang, 'osint.showing', 'Showing') + ' ' + Math.min(60, model.relationships.length) + ' / ' + model.relationships.length)
    ),
    OsintH('div', { className: 'rt-osint-tablewrap' },
      OsintH('table', { className: 'rt-osint-table' },
        OsintH('caption', { className: 'rt-sr-only' }, osintT(lang, 'osint.relationshipTableCaption', 'Graph relationships between OSINT targets and engagement nodes.')),
        OsintH('thead', null,
          OsintH('tr', null,
            OsintH('th', { scope: 'col' }, osintT(lang, 'osint.from', 'From')),
            OsintH('th', { scope: 'col' }, osintT(lang, 'osint.relation', 'Relation')),
            OsintH('th', { scope: 'col' }, osintT(lang, 'osint.to', 'To'))
          )
        ),
        OsintH('tbody', null, relationRows)
      )
    )
  ) : null;

  var recentLookups = model.lastLookups.length ? OsintH('details', { className: 'rt-osint-block rt-osint-details', key: 'lookups' },
    OsintH('summary', { className: 'rt-osint-block-title' }, osintT(lang, 'osint.lookups', 'Recent lookups')),
    OsintH('div', { className: 'rt-osint-lookups' }, model.lastLookups.map(function (lookup) {
      return OsintH('div', { className: 'rt-osint-lookup', key: lookup.key },
        OsintH('span', { className: 'rt-osint-lookup-service' }, lookup.service),
        OsintH('span', { className: 'rt-osint-lookup-target' }, lookup.target || '\u2014'),
        OsintH('span', { className: 'rt-osint-lookup-result ' + (lookup.ok ? 'rt-ok' : 'rt-err') },
          lookup.ok ? osintT(lang, 'osint.lookupOk', 'ok') + ' \u00b7 ' + String(lookup.facts) : (lookup.error || osintT(lang, 'osint.lookupFailed', 'Lookup failed')))
      );
    }))
  ) : null;

  var noMatch = sorted.length ? null : OsintH('div', { className: 'rt-osint-no-match', key: 'nomatch' },
    osintT(lang, 'osint.noMatch', 'No result matches this filter.'),
    ' ',
    OsintH(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setFilter('all'); setSearch(''); setSourceFilter('all'); setNewOnly(false); } }, osintT(lang, 'osint.clearFilter', 'Clear filter'))
  );

  return OsintH('div', { className: 'rt-osint', 'data-rt-osint': 'results', role: 'group', 'aria-label': osintT(lang, 'osint.dashboard', 'OSINT dashboard') },
    OsintH('div', { className: 'rt-osint-head', key: 'head' },
      OsintH('div', { className: 'rt-osint-head-main' },
        OsintH('div', { className: 'rt-osint-title' },
          OsintH(RT.Icon, { name: 'globe', size: 15 }),
          OsintH('span', null, osintT(lang, 'osint.dashboard', 'OSINT dashboard')),
          OsintH('span', { className: 'rt-osint-count' },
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
    OsintH('div', { className: 'rt-osint-toolbar', key: 'toolbar' },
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
      OsintH('label', { className: 'rt-osint-select-wrap' },
        OsintH('span', { className: 'rt-sr-only' }, osintT(lang, 'osint.sourceFilter', 'Filter by source')),
        OsintH('select', {
          className: 'rt-input rt-osint-select',
          value: sourceFilter,
          onChange: function (event) { setSourceFilter(event.target.value); },
          'aria-label': osintT(lang, 'osint.sourceFilter', 'Filter by source')
        },
          OsintH('option', { value: 'all' }, osintT(lang, 'osint.allSources', 'All sources')),
          sourceNames.map(function (name) { return OsintH('option', { value: name, key: 'src-' + name }, name); })
        )
      ),
      OsintH('button', {
        type: 'button',
        className: 'rt-osint-filter rt-osint-newonly',
        'aria-pressed': newOnly,
        onClick: function () { setNewOnly(!newOnly); }
      }, osintT(lang, 'osint.newOnly', 'NEW only')),
      OsintH('label', { className: 'rt-osint-select-wrap' },
        OsintH('span', { className: 'rt-sr-only' }, osintT(lang, 'osint.sortBy', 'Sort by')),
        OsintH('select', {
          className: 'rt-input rt-osint-select',
          value: sort.key,
          onChange: function (event) { setSort({ key: event.target.value, dir: event.target.value === 'target' || event.target.value === 'country' ? 'asc' : 'desc' }); },
          'aria-label': osintT(lang, 'osint.sortBy', 'Sort by')
        },
          OSINT_SORT_KEYS.map(function (key) {
            return OsintH('option', { value: key, key: 'sort-' + key }, osintT(lang, 'osint.sort.' + key, osintHumanize(key === 'relations' ? 'relations' : key)));
          })
        )
      ),
      OsintH(RT.Input, {
        className: 'rt-input rt-osint-search',
        type: 'search',
        value: search,
        placeholder: osintT(lang, 'osint.searchPlaceholder', 'Filter by target, ASN, source or country'),
        onChange: function (event) { setSearch(event.target.value); },
        'aria-label': osintT(lang, 'osint.searchPlaceholder', 'Filter by target, ASN, source or country')
      })
    ),
    OsintH('div', { className: 'rt-osint-scroll', key: 'body' },
      metrics,
      activity,
      panels,
      noMatch,
      sorted.length ? targetTable : null,
      sourceTable,
      relationTable,
      recentLookups
    ),
    selected ? OsintH(OsintDetail, {
      key: 'detail',
      item: selected,
      snapshot: snapshot,
      lang: lang,
      onClose: closeDetail,
      onOpenNode: onOpenNode,
      onOpenServices: onOpenServices
    }) : null
  );
};

RT.osintModel = {
  collect: osintCollect,
  inferKind: osintInferKind,
  normalizeItem: osintNormalizeItem,
  mergeInto: osintMergeInto,
  relations: osintRelations,
  relationships: osintRelationshipRows,
  sources: osintSourceStats,
  evidence: osintEvidence,
  activity: osintActivity,
  sort: osintSortItems,
  reputation: osintReputationEntries,
  detail: OsintDetail,
  kinds: OSINT_KINDS
};

/* ===== 50-api.js ===== */
/* Red Team sidebar — API inventory drawer (spec/GraphQL discovery and fuzz results). */

var h50 = RT.h

/* Discovery caps the inventory at 300 hosts-side; the drawer stays usable at 200. */
var API_UI_MAX_ENDPOINTS = 200
var API_UI_MAX_ANOMALIES = 10
var API_UI_TEXT_MAX = 120

/** Render one host value as bounded plain text. */
function apiUiText(value, max) {
  var limit = max || API_UI_TEXT_MAX
  if (value === undefined || value === null) return ''
  if (typeof value === 'string') return value.slice(0, limit)
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  try {
    return JSON.stringify(value).slice(0, limit)
  } catch (error) {
    return String(value).slice(0, limit)
  }
}

/** A count from a number or an array shape. */
function apiUiCount(value) {
  if (Array.isArray(value)) return value.length
  var count = Number(value)
  return isFinite(count) && count > 0 ? count : 0
}

function apiUiMethod(endpoint) {
  return String((endpoint && endpoint.method) || 'GET').toUpperCase()
}

function apiUiPath(endpoint) {
  if (!endpoint) return ''
  return String(endpoint.path || endpoint.url || '')
}

function apiUiSourceKey(source) {
  var value = String(source || '').toLowerCase()
  if (value === 'openapi' || value === 'spec') return 'api.badgeSpec'
  if (value === 'observed') return 'api.badgeObserved'
  if (value === 'word' || value === 'wordlist' || value === 'probe') return 'api.badgeWord'
  if (value === 'script' || value === 'js') return 'api.badgeScript'
  return ''
}

function apiUiAuthText(auth) {
  if (auth === undefined || auth === null || auth === '') return ''
  if (typeof auth === 'boolean') return auth ? 'true' : ''
  if (Array.isArray(auth)) return auth.map(String).join(', ').slice(0, API_UI_TEXT_MAX)
  if (typeof auth === 'object') return apiUiText(auth)
  return String(auth).slice(0, API_UI_TEXT_MAX)
}

function apiUiParamsText(params) {
  if (params === undefined || params === null || params === '') return ''
  if (Array.isArray(params)) return String(params.length)
  if (typeof params === 'number') return String(params)
  if (typeof params === 'object') return String(Object.keys(params).length)
  return String(params).slice(0, 40)
}

function apiUiStatusTone(status) {
  var code = Number(status)
  if (!isFinite(code) || code <= 0) return 'neutral'
  if (code >= 500) return 'danger'
  if (code === 401 || code === 403 || code === 429) return 'safe'
  if (code >= 200 && code < 400) return 'default'
  return 'neutral'
}

/** Accept either the inventory itself or a { result } / { api } wrapper. */
function apiUiResult(response) {
  if (!response || typeof response !== 'object') return null
  var value = response.result
  if (value === undefined) return null
  if (value && typeof value === 'object' && value.api && typeof value.api === 'object' && value.endpoints === undefined) {
    return value.api
  }
  return value
}

/* ---------------- API builder: manual endpoints, import, auth ------------- */

var API_UI_MANUAL_MAX = 50
var API_UI_IMPORT_MAX = 50
var API_UI_BULK_MAX = 50
var API_UI_AUTH_SECRET_MASK = '[redacted]'
var API_UI_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']

/** Localized text with an English fallback until core carries the new key. */
function apiUiSay(t, key, fallback, vars) {
  var text = ''
  if (typeof t === 'function') text = t(key, vars)
  if (text && text !== key) return text
  var out = String(fallback || '')
  if (vars) {
    Object.keys(vars).forEach(function (name) {
      out = out.split('{' + name + '}').join(String(vars[name]))
    })
  }
  return out
}

/** Never render secret material; references stay readable. */
function apiUiMask(value) {
  if (value === undefined || value === null || value === '') return ''
  var text = String(value)
  if (/^(?:env|secret|vault|keychain|ref):/.test(text)) return text
  if (text === API_UI_AUTH_SECRET_MASK) return text
  return API_UI_AUTH_SECRET_MASK
}

function apiUiScopeTone(scope) {
  if (scope === 'in') return 'default'
  if (scope === 'out') return 'danger'
  return 'neutral'
}

function apiUiScopeText(t, scope) {
  if (scope === 'in') return apiUiSay(t, 'apiManual.inScope', 'in scope')
  if (scope === 'out') return apiUiSay(t, 'apiManual.outOfScope', 'out of scope')
  return apiUiSay(t, 'apiManual.unverified', 'unverified')
}

function apiUiIsUrl(value) {
  return /^https?:\/\//i.test(String(value || ''))
}

/** "METHOD target" lines, or a bare target per line, for bulk add. */
function apiUiParseBulk(text) {
  var out = []
  String(text || '').split('\n').forEach(function (line) {
    var trimmed = line.trim()
    if (!trimmed || trimmed.charAt(0) === '#') return
    if (out.length >= API_UI_BULK_MAX) return
    var match = /^([A-Za-z]+)\s+(.+)$/.exec(trimmed)
    if (match) out.push({ method: match[1].toUpperCase(), target: match[2].trim() })
    else out.push({ method: 'GET', target: trimmed })
  })
  return out
}

/** Bulk entries become {method,url} or {method,path} payloads. */
function apiUiManualPayload(entry) {
  var target = String((entry && entry.target) || '').trim()
  var method = String((entry && entry.method) || 'GET').toUpperCase()
  if (apiUiIsUrl(target)) return { method: method, url: target }
  return { method: method, path: target }
}

function apiUiEndpointKey(endpoint) {
  return String((endpoint && endpoint.method) || 'GET').toUpperCase() + ' ' +
    String((endpoint && (endpoint.url || endpoint.path)) || '')
}

function apiUiDedupeEndpoints(list) {
  var seen = {}
  var out = []
  ;(Array.isArray(list) ? list : []).forEach(function (endpoint) {
    if (!endpoint || typeof endpoint !== 'object') return
    var key = apiUiEndpointKey(endpoint)
    if (seen[key]) return
    seen[key] = true
    out.push(endpoint)
  })
  return out
}

/** Parse "200,302" into a bounded status list for a login success check. */
function apiUiStatusCodes(value) {
  var out = []
  String(value || '').split(/[\s,;]+/).forEach(function (part) {
    var code = Math.trunc(Number(part))
    if (isFinite(code) && code >= 100 && code <= 599 && out.indexOf(code) < 0) out.push(code)
  })
  return out.slice(0, 6)
}

function apiUiImportCounts(preview) {
  var counts = (preview && preview.counts) || {}
  return {
    endpoints: Number(counts.endpoints) || 0,
    operations: Number(counts.operations) || 0,
    outOfScope: Number(counts.outOfScope) || 0,
    rejected: Number(counts.invalid) || 0,
  }
}

function apiUiAuthKindLabel(t, kind) {
  if (kind === 'basic') return apiUiSay(t, 'apiAuth.kindBasic', 'Basic')
  if (kind === 'bearer') return apiUiSay(t, 'apiAuth.kindBearer', 'Bearer / JWT')
  if (kind === 'header') return apiUiSay(t, 'apiAuth.kindHeader', 'API key / header')
  if (kind === 'cookie') return apiUiSay(t, 'apiAuth.kindCookie', 'Cookie / session')
  if (kind === 'form') return apiUiSay(t, 'apiAuth.kindForm', 'Form login')
  return apiUiSay(t, 'apiAuth.kindNone', 'None')
}

RT.components.ApiDrawer = function ApiDrawer(props) {
  var p = props || {}
  var t = typeof p.t === 'function'
    ? p.t
    : function (key, vars) { return RT.t(p.lang || RT.lang, key, vars) }
  var React = RT.React
  var snapshotApi = (p.snapshot && p.snapshot.api) || null

  var localHook = React.useState(null)
  var localApi = localHook[0]
  var setLocalApi = localHook[1]
  var busyHook = React.useState(false)
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var errorHook = React.useState('')
  var error = errorHook[0]
  var setError = errorHook[1]
  var baseHook = React.useState(snapshotApi && snapshotApi.baseUrl ? String(snapshotApi.baseUrl) : '')
  var baseUrl = baseHook[0]
  var setBaseUrl = baseHook[1]
  var copiedHook = React.useState('')
  var copiedUrl = copiedHook[0]
  var setCopiedUrl = copiedHook[1]
  var mounted = React.useRef(true)
  var tried = React.useRef(false)

  /* Manual endpoint builder. */
  var manualMethodHook = React.useState('GET')
  var manualMethod = manualMethodHook[0]
  var setManualMethod = manualMethodHook[1]
  var manualTargetHook = React.useState('')
  var manualTarget = manualTargetHook[0]
  var setManualTarget = manualTargetHook[1]
  var manualSummaryHook = React.useState('')
  var manualSummary = manualSummaryHook[0]
  var setManualSummary = manualSummaryHook[1]
  var manualBulkHook = React.useState('')
  var manualBulk = manualBulkHook[0]
  var setManualBulk = manualBulkHook[1]
  var manualResultHook = React.useState(null)
  var manualResult = manualResultHook[0]
  var setManualResult = manualResultHook[1]
  var manualBusyHook = React.useState(false)
  var manualBusy = manualBusyHook[0]
  var setManualBusy = manualBusyHook[1]
  var manualErrorHook = React.useState('')
  var manualError = manualErrorHook[0]
  var setManualError = manualErrorHook[1]

  /* Document import (Swagger / OpenAPI / Postman). */
  var importTextHook = React.useState('')
  var importText = importTextHook[0]
  var setImportText = importTextHook[1]
  var importNameHook = React.useState('')
  var importName = importNameHook[0]
  var setImportName = importNameHook[1]
  var importPreviewHook = React.useState(null)
  var importPreview = importPreviewHook[0]
  var setImportPreview = importPreviewHook[1]
  var importSelectedHook = React.useState({})
  var importSelected = importSelectedHook[0]
  var setImportSelected = importSelectedHook[1]
  var importBusyHook = React.useState(false)
  var importBusy = importBusyHook[0]
  var setImportBusy = importBusyHook[1]
  var importErrorHook = React.useState('')
  var importError = importErrorHook[0]
  var setImportError = importErrorHook[1]
  var importNoticeHook = React.useState('')
  var importNotice = importNoticeHook[0]
  var setImportNotice = importNoticeHook[1]

  /* Auth profile draft. */
  var defaultAuthDraft = {
    kind: 'bearer',
    label: '',
    username: '',
    password: '',
    token: '',
    headerName: 'X-Api-Key',
    headerValue: '',
    cookies: '',
    loginUrl: '',
    method: 'POST',
    usernameField: 'username',
    passwordField: 'password',
    mfaField: '',
    mfaCode: '',
    successStatus: '200,302',
    successUrl: '',
    successBody: '',
  }
  var authDraftHook = React.useState(defaultAuthDraft)
  var authDraft = authDraftHook[0]
  var setAuthDraft = authDraftHook[1]
  var authBusyHook = React.useState(false)
  var authBusy = authBusyHook[0]
  var setAuthBusy = authBusyHook[1]
  var authErrorHook = React.useState('')
  var authError = authErrorHook[0]
  var setAuthError = authErrorHook[1]
  var authNoticeHook = React.useState('')
  var authNotice = authNoticeHook[0]
  var setAuthNotice = authNoticeHook[1]

  function submitManual(endpoints) {
    if (!Array.isArray(endpoints) || !endpoints.length || manualBusy) return
    if (typeof p.act !== 'function') {
      setManualError(t('common.error'))
      return
    }
    setManualBusy(true)
    setManualError('')
    p.act('apiManualEndpoints', { endpoints: endpoints }).then(function (response) {
      if (!mounted.current) return
      setManualBusy(false)
      var value = apiUiResult(response)
      if (!value || typeof value !== 'object') {
        setManualError(t('common.error'))
        return
      }
      var accepted = Array.isArray(value.endpoints) ? value.endpoints : []
      var rejected = Array.isArray(value.rejected) ? value.rejected : []
      if (value.ok === false && !accepted.length) {
        setManualError(String(value.error || value.detail || rejected[0] && rejected[0].error || t('common.error')))
        return
      }
      setManualResult({ endpoints: accepted, rejected: rejected, counts: value.counts || {} })
      setManualTarget('')
      setManualBulk('')
      setManualSummary('')
      if (typeof p.onReload === 'function') p.onReload()
    }, function (failure) {
      if (!mounted.current) return
      setManualBusy(false)
      setManualError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function addManual() {
    var target = String(manualTarget || '').trim()
    if (!target) {
      setManualError(apiUiSay(t, 'apiManual.needTarget', 'Enter a path or an absolute URL.'))
      return
    }
    var payload = apiUiManualPayload({ method: manualMethod, target: target })
    if (manualSummary.trim()) payload.summary = manualSummary.trim()
    submitManual([payload])
  }

  function addManualBulk() {
    var entries = apiUiParseBulk(manualBulk)
    if (!entries.length) {
      setManualError(apiUiSay(t, 'apiManual.needTarget', 'Enter a path or an absolute URL.'))
      return
    }
    submitManual(entries.map(apiUiManualPayload))
  }

  function readImportFile(event) {
    var file = event && event.target && event.target.files && event.target.files[0]
    if (!file) return
    if (Number(file.size) > 4 * 1024 * 1024) {
      setImportError(apiUiSay(t, 'apiImport.tooLarge', 'The document is larger than 4 MB.'))
      return
    }
    if (typeof FileReader !== 'function') {
      setImportError(apiUiSay(t, 'apiImport.fileUnavailable', 'This browser cannot read local files; paste the document instead.'))
      return
    }
    var reader = new FileReader()
    reader.onload = function () {
      if (!mounted.current) return
      setImportText(String(reader.result || ''))
      setImportName(String(file.name || ''))
      setImportError('')
    }
    reader.onerror = function () {
      if (!mounted.current) return
      setImportError(apiUiSay(t, 'apiImport.fileFailed', 'The file could not be read.'))
    }
    reader.readAsText(file)
  }

  function previewImport() {
    var text = String(importText || '').trim()
    if (!text || importBusy) {
      if (!text) setImportError(apiUiSay(t, 'apiImport.needText', 'Choose a file or paste an OpenAPI, Swagger or Postman document.'))
      return
    }
    if (typeof p.act !== 'function') {
      setImportError(t('common.error'))
      return
    }
    setImportBusy(true)
    setImportError('')
    setImportNotice('')
    p.act('apiImport', { text: text, filename: String(importName || '') }).then(function (response) {
      if (!mounted.current) return
      setImportBusy(false)
      var value = apiUiResult(response)
      if (!value || typeof value !== 'object') {
        setImportError(t('common.error'))
        return
      }
      if (value.ok === false) {
        setImportPreview(null)
        setImportError(String(value.detail || value.error || t('common.error')))
        return
      }
      var list = Array.isArray(value.endpoints) ? value.endpoints : []
      var selected = {}
      list.forEach(function (endpoint, index) {
        if (index < API_UI_IMPORT_MAX && endpoint && endpoint.scope !== 'out') selected[index] = true
      })
      setImportPreview(value)
      setImportSelected(selected)
    }, function (failure) {
      if (!mounted.current) return
      setImportBusy(false)
      setImportError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function toggleImport(index) {
    var next = Object.assign({}, importSelected)
    if (next[index]) delete next[index]
    else next[index] = true
    setImportSelected(next)
  }

  function selectAllImported(checked) {
    var preview = importPreview
    var list = preview && Array.isArray(preview.endpoints) ? preview.endpoints : []
    var next = {}
    if (checked) {
      list.forEach(function (endpoint, index) {
        if (index < API_UI_IMPORT_MAX) next[index] = true
      })
    }
    setImportSelected(next)
  }

  function commitImport() {
    var preview = importPreview
    var list = preview && Array.isArray(preview.endpoints) ? preview.endpoints : []
    var chosen = list.filter(function (endpoint, index) { return Boolean(importSelected[index]) })
    if (!chosen.length || importBusy || typeof p.act !== 'function') return
    setImportBusy(true)
    setImportError('')
    setImportNotice('')
    p.act('apiImport', { endpoints: chosen, source: String(preview.source || '') }).then(function (response) {
      if (!mounted.current) return
      setImportBusy(false)
      var value = apiUiResult(response)
      if (!value || typeof value !== 'object') {
        setImportError(t('common.error'))
        return
      }
      if (value.ok === false) {
        setImportError(String(value.detail || value.error || t('common.error')))
        return
      }
      var added = Number(value.added)
      if (!isFinite(added)) added = chosen.length
      setImportNotice(apiUiSay(t, 'apiImport.added', '{n} endpoint(s) added.', { n: added }))
      setImportPreview(null)
      setImportSelected({})
      setImportText('')
      setImportName('')
      if (typeof p.onReload === 'function') p.onReload()
    }, function (failure) {
      if (!mounted.current) return
      setImportBusy(false)
      setImportError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function patchAuth(patch) {
    setAuthDraft(Object.assign({}, defaultAuthDraft, authDraft || {}, patch))
  }

  function authPayload() {
    var draft = Object.assign({}, defaultAuthDraft, authDraft || {})
    var kind = String(draft.kind || 'bearer')
    var profile = { kind: kind, label: String(draft.label || '') }
    if (kind === 'basic') {
      profile.username = String(draft.username || '')
      profile.password = String(draft.password || '')
    } else if (kind === 'bearer') {
      profile.token = String(draft.token || '')
    } else if (kind === 'header') {
      profile.headerName = String(draft.headerName || '')
      profile.headerValue = String(draft.headerValue || '')
    } else if (kind === 'cookie') {
      profile.cookies = String(draft.cookies || '')
    } else if (kind === 'form') {
      profile.loginUrl = String(draft.loginUrl || '')
      profile.method = String(draft.method || 'POST')
      profile.username = String(draft.username || '')
      profile.password = String(draft.password || '')
      profile.fields = {
        username: String(draft.usernameField || 'username'),
        password: String(draft.passwordField || 'password'),
        mfa: String(draft.mfaField || 'mfa'),
      }
      profile.mfaField = String(draft.mfaField || '')
      profile.mfaCode = String(draft.mfaCode || '')
      profile.successCheck = {
        status: apiUiStatusCodes(draft.successStatus),
        urlIncludes: String(draft.successUrl || ''),
        bodyIncludes: String(draft.successBody || ''),
      }
    }
    return profile
  }

  function authIncomplete(profile) {
    if (profile.kind === 'basic') return !profile.username || !profile.password
    if (profile.kind === 'bearer') return !profile.token
    if (profile.kind === 'header') return !profile.headerName || !profile.headerValue
    if (profile.kind === 'cookie') return !profile.cookies
    if (profile.kind === 'form') return !profile.loginUrl || !profile.username || !profile.password
    return false
  }

  function saveAuth() {
    if (authBusy || typeof p.act !== 'function') return
    var profile = authPayload()
    setAuthNotice('')
    if (authIncomplete(profile)) {
      setAuthError(apiUiSay(t, 'apiAuth.incomplete', 'Fill every required field before saving.'))
      return
    }
    setAuthBusy(true)
    setAuthError('')
    p.act('authSet', { profile: profile }).then(function (response) {
      if (!mounted.current) return
      setAuthBusy(false)
      var value = apiUiResult(response)
      if (!value || typeof value !== 'object') {
        setAuthError(t('common.error'))
        return
      }
      if (value.ok === false) {
        setAuthError(String(value.detail || value.error || t('common.error')))
        return
      }
      var next = value.profile || value.authProfile || null
      if (next && typeof next === 'object') {
        setLocalApi(Object.assign({}, localApi || snapshotApi || {}, { authProfile: next }))
      }
      setAuthDraft(Object.assign({}, defaultAuthDraft, authDraft || {}, {
        password: '',
        token: '',
        headerValue: '',
        mfaCode: '',
      }))
      setAuthNotice(apiUiSay(t, 'apiAuth.saved', 'Profile saved. Secrets stay host-side and are only shown redacted.'))
      if (typeof p.onReload === 'function') p.onReload()
    }, function (failure) {
      if (!mounted.current) return
      setAuthBusy(false)
      setAuthError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function clearAuth() {
    if (authBusy || typeof p.act !== 'function') return
    setAuthBusy(true)
    setAuthError('')
    setAuthNotice('')
    p.act('authClear').then(function (response) {
      if (!mounted.current) return
      setAuthBusy(false)
      var value = apiUiResult(response)
      if (value && value.ok === false) {
        setAuthError(String(value.detail || value.error || t('common.error')))
        return
      }
      var previous = localApi || snapshotApi || {}
      var next = Object.assign({}, previous)
      delete next.authProfile
      setLocalApi(next)
      setAuthNotice(apiUiSay(t, 'apiAuth.cleared', 'Authentication profile cleared.'))
    }, function (failure) {
      if (!mounted.current) return
      setAuthBusy(false)
      setAuthError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function requestStatus() {
    if (typeof p.act !== 'function') {
      setError(t('common.error'))
      return Promise.resolve()
    }
    setBusy(true)
    return p.act('apiStatus').then(function (response) {
      if (!mounted.current) return
      setBusy(false)
      var value = apiUiResult(response)
      if (!value || typeof value !== 'object') return
      if (value.ok === false) {
        setError(String(value.error || value.detail || t('common.error')))
        return
      }
      setError('')
      setLocalApi(Object.assign({}, localApi || {}, value))
      if (!baseUrl && value.baseUrl) setBaseUrl(String(value.baseUrl))
    }, function (failure) {
      if (!mounted.current) return
      setBusy(false)
      setError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function discover() {
    var target = String(baseUrl || '').trim()
    if (!target || busy) return
    if (typeof p.act !== 'function') {
      setError(t('common.error'))
      return
    }
    setBusy(true)
    setError('')
    p.act('apiDiscover', { baseUrl: target }).then(function (response) {
      if (!mounted.current) return
      setBusy(false)
      var value = apiUiResult(response)
      if (!value || typeof value !== 'object') {
        setError(t('common.error'))
        return
      }
      if (value.ok === false) {
        setError(String(value.error || value.detail || t('common.error')))
        return
      }
      setError('')
      var previous = localApi || snapshotApi || {}
      setLocalApi(Object.assign({}, previous, value))
      if (value.baseUrl) setBaseUrl(String(value.baseUrl))
      if (typeof p.onReload === 'function') p.onReload()
    }, function (failure) {
      if (!mounted.current) return
      setBusy(false)
      setError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function copyUrl(endpoint) {
    if (!endpoint) return
    var url = endpoint.url || endpoint.path
    if (!url) return
    var text = String(url)
    if (typeof RT.copyText !== 'function') return
    RT.copyText(text).then(function (ok) {
      if (!mounted.current) return
      if (ok) {
        setCopiedUrl(text)
        setError('')
      } else {
        setError(t('common.error'))
      }
    })
  }

  React.useEffect(function () {
    mounted.current = true
    if (snapshotApi || localApi || tried.current) return function () { mounted.current = false }
    tried.current = true
    requestStatus()
    return function () { mounted.current = false }
  }, [])

  var data = localApi || snapshotApi || {}
  var spec = data.spec || {}
  var graphql = data.graphql || null
  var specFound = Boolean(spec.found)
  var graphqlFound = Boolean(graphql && graphql.found)
  var stats = data.stats || {}
  var allEndpoints = Array.isArray(data.endpoints) ? data.endpoints.filter(Boolean) : []
  var endpoints = allEndpoints.slice().sort(function (a, b) {
    var byMethod = apiUiMethod(a).localeCompare(apiUiMethod(b))
    if (byMethod !== 0) return byMethod
    return apiUiPath(a).localeCompare(apiUiPath(b))
  }).slice(0, API_UI_MAX_ENDPOINTS)
  var endpointCount = allEndpoints.length

  var specMeta = [
    spec.title ? apiUiText(spec.title, 60) : '',
    spec.version ? 'v' + apiUiText(spec.version, 20) : '',
    isFinite(Number(spec.endpointCount))
      ? t('api.found', { n: Number(spec.endpointCount) })
      : (endpointCount ? t('api.found', { n: endpointCount }) : ''),
  ].filter(Boolean).join(' · ')
  if (!specMeta && specFound) specMeta = t('api.found', { n: endpointCount })

  var graphqlText = ''
  if (graphqlFound) {
    graphqlText = apiUiCount(graphql.types) + 'T · ' +
      apiUiCount(graphql.queries) + 'Q · ' + apiUiCount(graphql.mutations) + 'M'
  } else if (graphql) {
    graphqlText = t('api.emptyGraphql')
  } else {
    graphqlText = t('api.none')
  }

  var lastFuzz = data.lastFuzz || null
  var fuzzSummary = (lastFuzz && lastFuzz.summary) || {}
  var fuzzAnomalies = lastFuzz && Array.isArray(lastFuzz.anomalies)
    ? lastFuzz.anomalies.filter(Boolean).slice(0, API_UI_MAX_ANOMALIES)
    : []
  var anomalyCount = isFinite(Number(fuzzSummary.anomalies))
    ? Number(fuzzSummary.anomalies)
    : fuzzAnomalies.length

  function renderEndpoint(endpoint, index) {
    var method = apiUiMethod(endpoint)
    var path = apiUiPath(endpoint)
    var source = String(endpoint.source || '')
    var sourceKey = apiUiSourceKey(source)
    var status = endpoint.status
    var statusText = status === undefined || status === null || status === '' ? '—' : String(status)
    var url = String(endpoint.url || endpoint.path || '')
    return h50('div', {
      key: String(method) + ' ' + path + ' ' + index,
      className: 'rt-item rt-col',
      style: { gap: 3 },
      'data-rt-api-endpoint': method + ' ' + path,
    },
      h50('div', { className: 'rt-row', style: { alignItems: 'flex-start', flexWrap: 'wrap' } },
        h50('span', { className: 'rt-chip rt-mono', title: t('api.method') }, method),
        h50('span', { className: 'rt-mono', title: t('api.path'), style: { wordBreak: 'break-all', minWidth: 0, flex: '1 1 120px' } }, path || '—'),
        h50('span', { className: 'rt-spacer' }),
        h50(RT.Badge, { tone: apiUiStatusTone(status), title: t('api.status') }, statusText),
      ),
      h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', gap: 4 } },
        h50('span', { className: 'rt-chip', title: t('api.source') }, sourceKey ? t(sourceKey) : (apiUiText(source, 24) || '—')),
        h50('span', { className: 'rt-chip' }, t('api.auth') + ' ' + (apiUiAuthText(endpoint.auth) || '—')),
        h50('span', { className: 'rt-chip' }, t('api.params') + ' ' + (apiUiParamsText(endpoint.params) || '—')),
      ),
      h50('div', { className: 'rt-row' },
        h50('span', { className: 'rt-spacer' }),
        h50(RT.Btn, {
          size: 'sm',
          variant: 'ghost',
          onClick: function () { copyUrl(endpoint) },
          disabled: !url,
          title: t('api.copy'),
          ariaLabel: t('api.copy'),
        },
          h50(RT.Icon, { name: 'copy' }),
          h50('span', null, copiedUrl === url ? t('api.copied') : t('api.copy')),
        ),
      ),
    )
  }

  function renderAnomaly(anomaly, index) {
    var status = anomaly.status
    return h50('div', {
      key: 'anomaly-' + index,
      className: 'rt-item rt-col',
      style: { gap: 2 },
      'data-rt-api-anomaly': 'true',
    },
      h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
        h50('strong', { title: t('api.params'), style: { minWidth: 0, wordBreak: 'break-all' } },
          apiUiText(anomaly.parameter, 40) || '—'),
        h50('span', { className: 'rt-spacer' }),
        h50(RT.Badge, { tone: apiUiStatusTone(status) },
          t('api.status') + ' ' + (status === undefined || status === null ? '—' : String(status))),
      ),
      h50('div', { className: 'rt-mono', style: { wordBreak: 'break-all', fontSize: 11 } },
        apiUiText(anomaly.payload, API_UI_TEXT_MAX) || '—'),
      h50('div', { className: 'rt-dim', style: { fontSize: 10.5, wordBreak: 'break-word' } },
        apiUiText(anomaly.reason, API_UI_TEXT_MAX) || '—'),
    )
  }

  var statusRow = h50('div', {
    className: 'rt-row',
    role: 'status',
    'aria-live': 'polite',
    'aria-busy': busy ? 'true' : 'false',
    style: { flexWrap: 'wrap' },
  },
    h50(RT.Icon, { name: 'graph', size: 15 }),
    h50('strong', null, t('api.discovery')),
    h50('span', { className: 'rt-spacer' }),
    data.updatedAt
      ? h50('span', { className: 'rt-dim', style: { fontSize: 10.5 } },
        t('api.updated') + ' ' + RT.fmt.time(data.updatedAt))
      : null,
    h50(RT.Btn, {
      size: 'sm',
      variant: 'ghost',
      onClick: requestStatus,
      disabled: busy,
      title: t('common.refresh'),
      ariaLabel: t('common.refresh'),
    },
      h50(RT.Icon, { name: 'refresh' }),
      h50('span', null, t('common.refresh')),
    ),
  )

  var scopeNote = h50('div', { className: 'rt-row rt-dim', style: { fontSize: 11, alignItems: 'flex-start' } },
    h50(RT.Icon, { name: 'shield', size: 13 }),
    h50('span', { style: { flex: '1 1 160px', minWidth: 0 } }, t('api.scopeNote')),
  )

  var discoverBlock = h50('div', { className: 'rt-col', style: { gap: 4 }, 'aria-busy': busy ? 'true' : 'false' },
    h50(RT.Field, { label: t('api.baseUrl') },
      h50(RT.Input, {
        value: baseUrl,
        placeholder: t('api.baseUrl'),
        'aria-label': t('api.baseUrl'),
        onChange: function (event) { setBaseUrl(event.target.value) },
        onKeyDown: function (event) { if (event.key === 'Enter') discover() },
      }),
    ),
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
      h50(RT.Btn, {
        size: 'sm',
        variant: 'primary',
        onClick: discover,
        disabled: busy,
        title: t('api.discover'),
        ariaLabel: t('api.discover'),
      },
        h50(RT.Icon, { name: 'globe' }),
        h50('span', null, busy ? t('api.discovering') : t('api.discover')),
      ),
      busy
        ? h50('span', { className: 'rt-dim', role: 'status', 'aria-live': 'polite' }, t('api.discovering'))
        : null,
    ),
  )

  var badges = h50('div', { className: 'rt-col', style: { gap: 4 } },
    h50('div', { className: 'rt-item rt-col', style: { gap: 2 }, 'data-rt-api-badge': 'spec' },
      h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
        h50(RT.Icon, { name: 'file', size: 13 }),
        h50(RT.Badge, { tone: specFound ? 'default' : 'neutral' }, t('api.spec')),
        h50('span', { className: 'rt-spacer' }),
        h50('span', { className: 'rt-dim', style: { fontSize: 10.5 } },
          specFound ? (specMeta || t('api.found', { n: endpointCount })) : t('api.none')),
      ),
      specFound && spec.url
        ? h50('div', { className: 'rt-mono rt-dim', style: { fontSize: 10.5, wordBreak: 'break-all' } },
          apiUiText(spec.url, 200))
        : null,
    ),
    h50('div', { className: 'rt-item rt-col', style: { gap: 2 }, 'data-rt-api-badge': 'graphql' },
      h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
        h50(RT.Icon, { name: 'globe', size: 13 }),
        h50(RT.Badge, { tone: graphqlFound ? 'default' : 'neutral' }, t('api.graphql')),
        h50('span', { className: 'rt-spacer' }),
        h50('span', { className: 'rt-dim', style: { fontSize: 10.5, wordBreak: 'break-word' } }, graphqlText),
      ),
      graphqlFound && graphql.url
        ? h50('div', { className: 'rt-mono rt-dim', style: { fontSize: 10.5, wordBreak: 'break-all' } },
          apiUiText(graphql.url, 200))
        : null,
    ),
  )

  var endpointSection = h50('div', {
    className: 'rt-col',
    style: { gap: 5 },
    role: 'region',
    'aria-label': t('api.endpoints'),
  },
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
      h50(RT.Icon, { name: 'list', size: 13 }),
      h50('strong', null, t('api.endpoints')),
      h50('span', { className: 'rt-spacer' }),
      endpointCount
        ? h50('span', { className: 'rt-chip' }, t('api.found', { n: endpointCount }))
        : null,
    ),
    endpoints.length
      ? h50('div', { className: 'rt-col', style: { gap: 5 } }, endpoints.map(renderEndpoint))
      : h50(RT.Empty, {
        icon: 'globe',
        title: t('api.noEndpoints'),
        hint: t('api.scopeNote'),
      }),
  )

  var fuzzSection = lastFuzz
    ? h50('div', {
      className: 'rt-col',
      style: { gap: 5 },
      role: 'region',
      'aria-label': t('api.lastFuzz'),
    },
      h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
        h50(RT.Icon, { name: 'bolt', size: 13 }),
        h50('strong', null, t('api.lastFuzz')),
        h50('span', { className: 'rt-spacer' }),
        h50('span', { className: 'rt-chip' }, t('api.requests') + ' ' + (Number(fuzzSummary.requests) || 0)),
        h50(RT.Badge, { tone: anomalyCount > 0 ? 'danger' : 'neutral' },
          t('api.anomalies') + ' ' + anomalyCount),
      ),
      fuzzAnomalies.length
        ? h50('div', { className: 'rt-col', style: { gap: 5 } }, fuzzAnomalies.map(renderAnomaly))
        : h50('div', { className: 'rt-dim', style: { fontSize: 11 } }, t('api.fuzzNote')),
    )
    : null

  var authProfile = data.authProfile && typeof data.authProfile === 'object' ? data.authProfile : null
  var authProfileKind = String((authProfile && authProfile.kind) || '')
  var authProfileExpired = Boolean(authProfile && authProfile.expired)
  var manualStored = allEndpoints.filter(function (endpoint) {
    return String(endpoint.source || '').toLowerCase() === 'manual'
  })
  var manualLocal = manualResult && Array.isArray(manualResult.endpoints) ? manualResult.endpoints : []
  var manualEndpoints = apiUiDedupeEndpoints(manualStored.concat(manualLocal)).slice(0, API_UI_MANUAL_MAX)
  var manualRejected = manualResult && Array.isArray(manualResult.rejected) ? manualResult.rejected : []
  var importedList = importPreview && Array.isArray(importPreview.endpoints) ? importPreview.endpoints : []
  var importedSkipped = importPreview && Array.isArray(importPreview.skipped) ? importPreview.skipped : []
  var importCounts = apiUiImportCounts(importPreview)
  var importWarnings = importPreview && Array.isArray(importPreview.warnings) ? importPreview.warnings : []
  var selectedCount = importedList.filter(function (endpoint, index) {
    return Boolean(importSelected[index])
  }).length

  function renderManualRow(endpoint, index) {
    var method = apiUiMethod(endpoint)
    var path = apiUiPath(endpoint)
    return h50('div', {
      key: 'manual-' + method + '-' + path + '-' + index,
      className: 'rt-item rt-col',
      style: { gap: 3 },
      'data-rt-api-manual': method + ' ' + path,
    },
      h50('div', { className: 'rt-row', style: { alignItems: 'flex-start', flexWrap: 'wrap' } },
        h50('span', { className: 'rt-chip rt-mono' }, method),
        h50('span', { className: 'rt-mono', style: { wordBreak: 'break-all', minWidth: 0, flex: '1 1 130px' } }, path || '—'),
        h50('span', { className: 'rt-spacer' }),
        h50(RT.Badge, { tone: apiUiScopeTone(endpoint.scope) }, apiUiScopeText(t, endpoint.scope)),
      ),
      endpoint.summary || endpoint.url
        ? h50('div', { className: 'rt-dim', style: { fontSize: 10.5, wordBreak: 'break-word' } },
          apiUiText(endpoint.summary, 100) || apiUiText(endpoint.url, 160))
        : null,
    )
  }

  function renderImportRow(endpoint, index) {
    var method = apiUiMethod(endpoint)
    var path = apiUiPath(endpoint)
    return h50('label', {
      key: 'import-' + method + '-' + path + '-' + index,
      className: 'rt-item rt-row',
      style: { gap: 5, alignItems: 'center', flexWrap: 'wrap' },
      'data-rt-api-import-endpoint': method + ' ' + path,
    },
      h50('input', {
        type: 'checkbox',
        checked: Boolean(importSelected[index]),
        'aria-label': apiUiSay(t, 'apiImport.select', 'Select endpoint') + ' ' + method + ' ' + path,
        onChange: function () { toggleImport(index) },
      }),
      h50('span', { className: 'rt-chip rt-mono' }, method),
      h50('span', { className: 'rt-mono', style: { wordBreak: 'break-all', minWidth: 0, flex: '1 1 130px' } }, path || '—'),
      h50(RT.Badge, { tone: apiUiScopeTone(endpoint.scope) }, apiUiScopeText(t, endpoint.scope)),
    )
  }

  function authSecretField(label, value, placeholder, onChange) {
    return h50(RT.Field, { label: label },
      h50(RT.Input, {
        type: 'password',
        autoComplete: 'off',
        value: value,
        placeholder: placeholder,
        'aria-label': label,
        onChange: function (event) { onChange(String(event.target.value)) },
      }),
    )
  }

  function authTextField(label, value, placeholder, onChange) {
    return h50(RT.Field, { label: label },
      h50(RT.Input, {
        value: value,
        placeholder: placeholder,
        'aria-label': label,
        onChange: function (event) { onChange(String(event.target.value)) },
      }),
    )
  }

  var manualSection = h50('div', {
    className: 'rt-col',
    style: { gap: 5 },
    role: 'region',
    'aria-label': apiUiSay(t, 'apiManual.title', 'Manual endpoints'),
  },
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
      h50(RT.Icon, { name: 'list', size: 13 }),
      h50('strong', null, apiUiSay(t, 'apiManual.title', 'Manual endpoints')),
      h50('span', { className: 'rt-spacer' }),
      h50('span', { className: 'rt-chip' }, String(manualEndpoints.length)),
    ),
    h50('div', { className: 'rt-dim', style: { fontSize: 11 } },
      apiUiSay(t, 'apiManual.hint', 'Add one endpoint or many. The host validates each path and checks it against the engagement scope.'),
    ),
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
      h50(RT.Field, { label: apiUiSay(t, 'apiManual.method', 'Method') },
        h50('select', {
          className: 'rt-select',
          value: manualMethod,
          'aria-label': apiUiSay(t, 'apiManual.method', 'Method'),
          onChange: function (event) { setManualMethod(String(event.target.value || 'GET')) },
        }, API_UI_METHODS.map(function (method) {
          return h50('option', { key: method, value: method }, method)
        })),
      ),
      h50(RT.Field, { label: apiUiSay(t, 'apiManual.target', 'Path or URL') },
        h50(RT.Input, {
          value: manualTarget,
          placeholder: apiUiSay(t, 'apiManual.placeholder', '/api/v1/users or https://example.test/api/v1/users'),
          'aria-label': apiUiSay(t, 'apiManual.target', 'Path or URL'),
          onChange: function (event) { setManualTarget(event.target.value) },
          onKeyDown: function (event) { if (event.key === 'Enter') addManual() },
        }),
      ),
    ),
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
      h50(RT.Field, { label: apiUiSay(t, 'apiManual.summary', 'Summary (optional)') },
        h50(RT.Input, {
          value: manualSummary,
          placeholder: apiUiSay(t, 'apiManual.summaryPlaceholder', 'Short description'),
          'aria-label': apiUiSay(t, 'apiManual.summary', 'Summary (optional)'),
          onChange: function (event) { setManualSummary(event.target.value) },
        }),
      ),
      h50(RT.Btn, {
        size: 'sm',
        variant: 'primary',
        onClick: addManual,
        disabled: manualBusy,
        title: apiUiSay(t, 'apiManual.add', 'Add endpoint'),
        ariaLabel: apiUiSay(t, 'apiManual.add', 'Add endpoint'),
      },
        h50(RT.Icon, { name: 'check' }),
        h50('span', null, apiUiSay(t, 'apiManual.add', 'Add endpoint')),
      ),
    ),
    h50('div', { className: 'rt-col', style: { gap: 3 } },
      h50(RT.Field, { label: apiUiSay(t, 'apiManual.bulk', 'Add many (one per line: METHOD /path)') },
        h50('textarea', {
          className: 'rt-textarea',
          rows: 3,
          value: manualBulk,
          placeholder: 'GET /api/v1/users\nPOST https://example.test/api/v1/items',
          'aria-label': apiUiSay(t, 'apiManual.bulk', 'Add many (one per line: METHOD /path)'),
          onChange: function (event) { setManualBulk(event.target.value) },
        }),
      ),
      h50('div', { className: 'rt-row' },
        h50('span', { className: 'rt-spacer' }),
        h50(RT.Btn, {
          size: 'sm',
          variant: 'default',
          onClick: addManualBulk,
          disabled: manualBusy,
          title: apiUiSay(t, 'apiManual.addMany', 'Add all'),
          ariaLabel: apiUiSay(t, 'apiManual.addMany', 'Add all'),
        },
          h50(RT.Icon, { name: 'upload' }),
          h50('span', null, apiUiSay(t, 'apiManual.addMany', 'Add all')),
        ),
      ),
    ),
    manualBusy
      ? h50('div', { className: 'rt-dim', role: 'status', 'aria-live': 'polite', 'aria-busy': 'true', style: { fontSize: 11 } },
        apiUiSay(t, 'apiManual.working', 'Validating endpoints…'))
      : null,
    manualError ? h50('div', { className: 'rt-banner error', role: 'alert' }, manualError) : null,
    manualRejected.length
      ? h50('div', { className: 'rt-col', style: { gap: 2 } }, manualRejected.slice(0, 5).map(function (row, index) {
        return h50('div', { key: 'manual-rejected-' + index, className: 'rt-dim', style: { fontSize: 10.5 } },
          (apiUiText(row.target || row.method, 90) || '—') + ' · ' + apiUiText(row.error, 60))
      }))
      : null,
    manualEndpoints.length
      ? h50('div', { className: 'rt-col', style: { gap: 5 } }, manualEndpoints.map(renderManualRow))
      : h50('div', { className: 'rt-dim', style: { fontSize: 11 } },
        apiUiSay(t, 'apiManual.empty', 'No manual endpoints yet.')),
  )

  var importSection = h50('div', {
    className: 'rt-col',
    style: { gap: 5 },
    role: 'region',
    'aria-label': apiUiSay(t, 'apiImport.title', 'Import Swagger / Postman'),
  },
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
      h50(RT.Icon, { name: 'upload', size: 13 }),
      h50('strong', null, apiUiSay(t, 'apiImport.title', 'Import Swagger / Postman')),
      h50('span', { className: 'rt-spacer' }),
      importPreview ? h50('span', { className: 'rt-chip' }, String(importedList.length)) : null,
    ),
    h50('div', { className: 'rt-dim', style: { fontSize: 11 } },
      apiUiSay(t, 'apiImport.hint', 'OpenAPI 3, Swagger 2 and Postman v2.1 are recognized. Nothing is sent until you add selected endpoints.'),
    ),
    h50('div', { className: 'rt-col', style: { gap: 3 } },
      h50('input', {
        type: 'file',
        accept: '.json,.yaml,.yml,application/json,text/yaml',
        'aria-label': apiUiSay(t, 'apiImport.file', 'Import file'),
        onChange: readImportFile,
      }),
      h50(RT.Field, { label: apiUiSay(t, 'apiImport.paste', 'Or paste the document') },
        h50('textarea', {
          className: 'rt-textarea',
          rows: 3,
          value: importText,
          placeholder: '{"openapi":"3.0.3", …}',
          'aria-label': apiUiSay(t, 'apiImport.paste', 'Or paste the document'),
          onChange: function (event) { setImportText(event.target.value) },
        }),
      ),
      h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
        h50('span', { className: 'rt-spacer' }),
        h50(RT.Btn, {
          size: 'sm',
          variant: 'primary',
          onClick: previewImport,
          disabled: importBusy,
          title: apiUiSay(t, 'apiImport.preview', 'Preview import'),
          ariaLabel: apiUiSay(t, 'apiImport.preview', 'Preview import'),
        },
          h50(RT.Icon, { name: 'upload' }),
          h50('span', null, importBusy
            ? apiUiSay(t, 'apiImport.parsing', 'Parsing…')
            : apiUiSay(t, 'apiImport.preview', 'Preview import')),
        ),
      ),
    ),
    importBusy
      ? h50('div', { className: 'rt-dim', role: 'status', 'aria-live': 'polite', 'aria-busy': 'true', style: { fontSize: 11 } },
        apiUiSay(t, 'apiImport.parsing', 'Parsing…'))
      : null,
    importError ? h50('div', { className: 'rt-banner error', role: 'alert' }, importError) : null,
    importNotice ? h50('div', { className: 'rt-dim', role: 'status', 'aria-live': 'polite', style: { fontSize: 11 } }, importNotice) : null,
    importPreview
      ? h50('div', { className: 'rt-item rt-col', style: { gap: 3 } },
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
          h50(RT.Badge, { tone: 'default' }, apiUiText(importPreview.source, 20) || 'document'),
          h50('span', { className: 'rt-mono', style: { minWidth: 0, wordBreak: 'break-word', flex: '1 1 120px' } },
            apiUiText(importPreview.title, 100) || apiUiSay(t, 'apiImport.untitled', 'Untitled document')),
          importPreview.version
            ? h50('span', { className: 'rt-chip' }, 'v' + apiUiText(importPreview.version, 20))
            : null,
        ),
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
          h50('span', { className: 'rt-chip' }, apiUiSay(t, 'apiImport.counts', '{n} endpoints', { n: importCounts.endpoints })),
          importCounts.outOfScope
            ? h50('span', { className: 'rt-chip' }, apiUiSay(t, 'apiImport.skipped', '{n} out of scope', { n: importCounts.outOfScope }))
            : null,
          importCounts.rejected
            ? h50('span', { className: 'rt-chip' }, apiUiSay(t, 'apiImport.invalid', '{n} invalid', { n: importCounts.rejected }))
            : null,
        ),
        importPreview.baseUrl
          ? h50('div', { className: 'rt-mono rt-dim', style: { fontSize: 10.5, wordBreak: 'break-all' } },
            apiUiText(importPreview.baseUrl, 180))
          : null,
        importedSkipped.length
          ? h50('div', { className: 'rt-dim', style: { fontSize: 10.5 } },
            apiUiSay(t, 'apiImport.skippedNote', 'Skipped outside scope:') + ' ' +
            importedSkipped.slice(0, 5).map(function (row) {
              return String(row.method || '') + ' ' + String(row.path || '')
            }).join(', '))
          : null,
        importWarnings.length
          ? h50('div', { className: 'rt-dim', style: { fontSize: 10.5 } }, apiUiText(importWarnings[0], 160))
          : null,
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
          h50(RT.Btn, {
            size: 'sm',
            variant: 'ghost',
            onClick: function () { selectAllImported(true) },
            disabled: importBusy,
            title: apiUiSay(t, 'apiImport.selectAll', 'Select all'),
            ariaLabel: apiUiSay(t, 'apiImport.selectAll', 'Select all'),
          }, h50('span', null, apiUiSay(t, 'apiImport.selectAll', 'Select all'))),
          h50(RT.Btn, {
            size: 'sm',
            variant: 'ghost',
            onClick: function () { selectAllImported(false) },
            disabled: importBusy,
            title: apiUiSay(t, 'apiImport.selectNone', 'Select none'),
            ariaLabel: apiUiSay(t, 'apiImport.selectNone', 'Select none'),
          }, h50('span', null, apiUiSay(t, 'apiImport.selectNone', 'Select none'))),
          h50('span', { className: 'rt-spacer' }),
          h50(RT.Btn, {
            size: 'sm',
            variant: 'primary',
            onClick: commitImport,
            disabled: importBusy || selectedCount === 0,
            title: apiUiSay(t, 'apiImport.addSelected', 'Add selected'),
            ariaLabel: apiUiSay(t, 'apiImport.addSelected', 'Add selected'),
          },
            h50(RT.Icon, { name: 'check' }),
            h50('span', null, apiUiSay(t, 'apiImport.addSelected', 'Add selected') + ' (' + selectedCount + ')'),
          ),
        ),
        importedList.slice(0, API_UI_IMPORT_MAX).length
          ? h50('div', { className: 'rt-col', style: { gap: 3 } }, importedList.slice(0, API_UI_IMPORT_MAX).map(renderImportRow))
          : h50('div', { className: 'rt-dim', style: { fontSize: 11 } },
            apiUiSay(t, 'apiImport.empty', 'The document contains no importable operations.')),
      )
      : null,
  )

  var authSection = h50('div', {
    className: 'rt-col',
    style: { gap: 5 },
    role: 'region',
    'aria-label': apiUiSay(t, 'apiAuth.title', 'Authentication profile'),
  },
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
      h50(RT.Icon, { name: 'shield', size: 13 }),
      h50('strong', null, apiUiSay(t, 'apiAuth.title', 'Authentication profile')),
      h50('span', { className: 'rt-spacer' }),
      authProfile
        ? h50(RT.Badge, { tone: authProfileExpired ? 'danger' : 'default' },
          authProfileExpired
            ? apiUiSay(t, 'apiAuth.expired', 'expired')
            : apiUiSay(t, 'apiAuth.active', 'saved'))
        : h50(RT.Badge, { tone: 'neutral' }, apiUiSay(t, 'apiAuth.none', 'none')),
    ),
    h50('div', { className: 'rt-dim', style: { fontSize: 11 } },
      apiUiSay(t, 'apiAuth.hint', 'Secrets stay host-side: the drawer only ever receives redacted values.'),
    ),
    authProfile
      ? h50('div', { className: 'rt-item rt-col', style: { gap: 2 }, 'data-rt-api-auth': authProfileKind },
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
          h50('span', { className: 'rt-chip' }, apiUiAuthKindLabel(t, authProfileKind)),
          authProfile.label ? h50('span', { className: 'rt-chip' }, apiUiText(authProfile.label, 40)) : null,
          authProfile.username ? h50('span', { className: 'rt-chip' }, apiUiText(authProfile.username, 60)) : null,
          authProfile.expiresAt
            ? h50('span', { className: 'rt-chip' }, apiUiSay(t, 'apiAuth.expires', 'expires') + ' ' + RT.fmt.time(authProfile.expiresAt))
            : null,
        ),
        h50('div', { className: 'rt-col', style: { gap: 1, fontSize: 10.5 } },
          authProfile.password ? h50('div', { className: 'rt-mono rt-dim' }, 'password ' + apiUiMask(authProfile.password)) : null,
          authProfile.token ? h50('div', { className: 'rt-mono rt-dim' }, 'token ' + apiUiMask(authProfile.token)) : null,
          authProfile.headerName
            ? h50('div', { className: 'rt-mono rt-dim' }, apiUiText(authProfile.headerName, 40) + ' ' + apiUiMask(authProfile.headerValue))
            : null,
          authProfile.cookies && authProfile.cookies.length
            ? h50('div', { className: 'rt-mono rt-dim' }, 'cookies ' + String(authProfile.cookies.length))
            : null,
          authProfile.loginUrl
            ? h50('div', { className: 'rt-mono rt-dim', style: { wordBreak: 'break-all' } }, apiUiText(authProfile.loginUrl, 160))
            : null,
        ),
      )
      : h50('div', { className: 'rt-dim', style: { fontSize: 11 } },
        apiUiSay(t, 'apiAuth.empty', 'No profile saved. Add one below; it is used for web and API testing.')),
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
      h50(RT.Field, { label: apiUiSay(t, 'apiAuth.kind', 'Type') },
        h50('select', {
          className: 'rt-select',
          value: String((authDraft && authDraft.kind) || 'bearer'),
          'aria-label': apiUiSay(t, 'apiAuth.kind', 'Type'),
          onChange: function (event) { patchAuth({ kind: String(event.target.value || 'bearer') }) },
        }, ['basic', 'bearer', 'header', 'cookie', 'form'].map(function (kind) {
          return h50('option', { key: kind, value: kind }, apiUiAuthKindLabel(t, kind))
        })),
      ),
      authTextField(
        apiUiSay(t, 'apiAuth.label', 'Label'),
        String((authDraft && authDraft.label) || ''),
        apiUiSay(t, 'apiAuth.labelPlaceholder', 'e.g. staging admin'),
        function (value) { patchAuth({ label: value }) },
      ),
    ),
    String((authDraft && authDraft.kind) || 'bearer') === 'basic'
      ? h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
        authTextField(
          apiUiSay(t, 'apiAuth.username', 'Username / email'),
          String((authDraft && authDraft.username) || ''),
          'alice@example.com',
          function (value) { patchAuth({ username: value }) },
        ),
        authSecretField(
          apiUiSay(t, 'apiAuth.password', 'Password'),
          String((authDraft && authDraft.password) || ''),
          '••••••••',
          function (value) { patchAuth({ password: value }) },
        ),
      )
      : null,
    String((authDraft && authDraft.kind) || 'bearer') === 'bearer'
      ? authSecretField(
        apiUiSay(t, 'apiAuth.token', 'Bearer token / JWT'),
        String((authDraft && authDraft.token) || ''),
        'eyJhbGciOi…',
        function (value) { patchAuth({ token: value }) },
      )
      : null,
    String((authDraft && authDraft.kind) || 'bearer') === 'header'
      ? h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
        authTextField(
          apiUiSay(t, 'apiAuth.headerName', 'Header name'),
          String((authDraft && authDraft.headerName) || ''),
          'X-Api-Key',
          function (value) { patchAuth({ headerName: value }) },
        ),
        authSecretField(
          apiUiSay(t, 'apiAuth.headerValue', 'Header value'),
          String((authDraft && authDraft.headerValue) || ''),
          '••••••••',
          function (value) { patchAuth({ headerValue: value }) },
        ),
      )
      : null,
    String((authDraft && authDraft.kind) || 'bearer') === 'cookie'
      ? h50(RT.Field, { label: apiUiSay(t, 'apiAuth.cookies', 'Cookies (name=value; name2=value2)') },
        h50('textarea', {
          className: 'rt-textarea',
          rows: 2,
          value: String((authDraft && authDraft.cookies) || ''),
          placeholder: 'session=…; csrf=…',
          'aria-label': apiUiSay(t, 'apiAuth.cookies', 'Cookies (name=value; name2=value2)'),
          onChange: function (event) { patchAuth({ cookies: event.target.value }) },
        }),
      )
      : null,
    String((authDraft && authDraft.kind) || 'bearer') === 'form'
      ? h50('div', { className: 'rt-col', style: { gap: 4 } },
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
          authTextField(
            apiUiSay(t, 'apiAuth.loginUrl', 'Login URL'),
            String((authDraft && authDraft.loginUrl) || ''),
            'https://app.example.com/login',
            function (value) { patchAuth({ loginUrl: value }) },
          ),
          h50(RT.Field, { label: apiUiSay(t, 'apiAuth.loginMethod', 'Method') },
            h50('select', {
              className: 'rt-select',
              value: String((authDraft && authDraft.method) || 'POST'),
              'aria-label': apiUiSay(t, 'apiAuth.loginMethod', 'Method'),
              onChange: function (event) { patchAuth({ method: String(event.target.value || 'POST') }) },
            },
              h50('option', { value: 'POST' }, 'POST'),
              h50('option', { value: 'GET' }, 'GET'),
            ),
          ),
        ),
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
          authTextField(
            apiUiSay(t, 'apiAuth.username', 'Username / email'),
            String((authDraft && authDraft.username) || ''),
            'alice@example.com',
            function (value) { patchAuth({ username: value }) },
          ),
          authSecretField(
            apiUiSay(t, 'apiAuth.password', 'Password'),
            String((authDraft && authDraft.password) || ''),
            '••••••••',
            function (value) { patchAuth({ password: value }) },
          ),
        ),
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
          authTextField(
            apiUiSay(t, 'apiAuth.usernameField', 'Username field'),
            String((authDraft && authDraft.usernameField) || ''),
            'username',
            function (value) { patchAuth({ usernameField: value }) },
          ),
          authTextField(
            apiUiSay(t, 'apiAuth.passwordField', 'Password field'),
            String((authDraft && authDraft.passwordField) || ''),
            'password',
            function (value) { patchAuth({ passwordField: value }) },
          ),
        ),
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
          authTextField(
            apiUiSay(t, 'apiAuth.mfaField', 'MFA field (optional)'),
            String((authDraft && authDraft.mfaField) || ''),
            'otp',
            function (value) { patchAuth({ mfaField: value }) },
          ),
          authSecretField(
            apiUiSay(t, 'apiAuth.mfaCode', 'MFA code'),
            String((authDraft && authDraft.mfaCode) || ''),
            '123456',
            function (value) { patchAuth({ mfaCode: value }) },
          ),
        ),
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
          authTextField(
            apiUiSay(t, 'apiAuth.successStatus', 'Success status'),
            String((authDraft && authDraft.successStatus) || ''),
            '200,302',
            function (value) { patchAuth({ successStatus: value }) },
          ),
          authTextField(
            apiUiSay(t, 'apiAuth.successUrl', 'URL contains'),
            String((authDraft && authDraft.successUrl) || ''),
            '/dashboard',
            function (value) { patchAuth({ successUrl: value }) },
          ),
          authTextField(
            apiUiSay(t, 'apiAuth.successBody', 'Body contains'),
            String((authDraft && authDraft.successBody) || ''),
            'logout',
            function (value) { patchAuth({ successBody: value }) },
          ),
        ),
      )
      : null,
    authBusy
      ? h50('div', { className: 'rt-dim', role: 'status', 'aria-live': 'polite', 'aria-busy': 'true', style: { fontSize: 11 } },
        apiUiSay(t, 'apiAuth.working', 'Saving profile…'))
      : null,
    authError ? h50('div', { className: 'rt-banner error', role: 'alert' }, authError) : null,
    authNotice ? h50('div', { className: 'rt-dim', role: 'status', 'aria-live': 'polite', style: { fontSize: 11 } }, authNotice) : null,
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
      h50('span', { className: 'rt-spacer' }),
      h50(RT.Btn, {
        size: 'sm',
        variant: 'primary',
        onClick: saveAuth,
        disabled: authBusy,
        title: apiUiSay(t, 'apiAuth.save', 'Save profile'),
        ariaLabel: apiUiSay(t, 'apiAuth.save', 'Save profile'),
      },
        h50(RT.Icon, { name: 'check' }),
        h50('span', null, apiUiSay(t, 'apiAuth.save', 'Save profile')),
      ),
      h50(RT.Btn, {
        size: 'sm',
        variant: 'ghost',
        onClick: clearAuth,
        disabled: authBusy || !authProfile,
        title: apiUiSay(t, 'apiAuth.clear', 'Clear profile'),
        ariaLabel: apiUiSay(t, 'apiAuth.clear', 'Clear profile'),
      },
        h50(RT.Icon, { name: 'x' }),
        h50('span', null, apiUiSay(t, 'apiAuth.clear', 'Clear profile')),
      ),
    ),
  )


  return h50(RT.Drawer, {
    title: t('api.title'),
    icon: 'globe',
    onClose: p.onClose,
  },
    error ? h50('div', { className: 'rt-banner error', role: 'alert' }, error) : null,
    h50('div', { className: 'rt-col', style: { gap: 5 } },
      statusRow,
      h50('div', { className: 'rt-dim', style: { fontSize: 11 } }, t('api.subtitle')),
      scopeNote,
    ),
    discoverBlock,
    badges,
    manualSection,
    importSection,
    authSection,
    endpointSection,
    fuzzSection,
  )
}

/* ===== 60-evidence.js ===== */
/* Red Team sidebar — evidence vault drawer (hash-stamped proofs and packages). */

var h60 = RT.h

/* The snapshot keeps a tail, the Host list defaults to 200; the drawer renders
   at most the same bound so a long engagement cannot flood the panel. */
var EVIDENCE_UI_MAX_ITEMS = 200
var EVIDENCE_UI_PREVIEW_MAX = 240

var EVIDENCE_UI_FILTERS = [
  { id: 'all', key: 'evidence.filterAll' },
  { id: 'screenshots', key: 'evidence.screenshots' },
  { id: 'http', key: 'evidence.http' },
  { id: 'tool', key: 'evidence.tool' },
  { id: 'json', key: 'evidence.json' },
  { id: 'notes', key: 'evidence.notes' },
]

var EVIDENCE_UI_KIND_KEYS = {
  screenshot: 'evidence.screenshots',
  http: 'evidence.http',
  'tool-output': 'evidence.tool',
  tool: 'evidence.tool',
  json: 'evidence.json',
  scan: 'evidence.json',
  note: 'evidence.notes',
}

/** Render one value as bounded plain text (never as HTML). */
function evidenceUiText(value, max) {
  var limit = max || EVIDENCE_UI_PREVIEW_MAX
  if (value === undefined || value === null) return ''
  if (typeof value === 'string') return value.slice(0, limit)
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  try {
    return JSON.stringify(value).slice(0, limit)
  } catch (error) {
    return String(value).slice(0, limit)
  }
}

function evidenceUiNumber(value, fallback) {
  var parsed = Number(value)
  return isFinite(parsed) && parsed >= 0 ? parsed : fallback
}

/** Host actions answer { result, state } or, in tests, the payload itself. */
function evidenceUiResult(response) {
  if (!response || typeof response !== 'object') return null
  if (response.result !== undefined) return response.result
  return response
}

function evidenceUiError(value) {
  if (!value) return ''
  if (typeof value === 'string') return value
  return String(value.error || value.detail || value.message || '')
}

/** The snapshot carries at most the tail; never render more than the UI cap. */
function evidenceUiItems(data) {
  var items = data && Array.isArray(data.items) ? data.items : []
  return items.filter(Boolean).slice(0, EVIDENCE_UI_MAX_ITEMS)
}

function evidenceUiFilterIds(item) {
  var kind = String((item && item.kind) || '').toLowerCase()
  if (kind === 'screenshot') return ['screenshots']
  if (kind === 'http') return ['http']
  if (kind === 'tool-output' || kind === 'tool') return ['tool']
  if (kind === 'json' || kind === 'scan') return ['json']
  if (kind === 'note') return ['notes']
  return []
}

function evidenceUiKindLabel(t, kind) {
  var key = EVIDENCE_UI_KIND_KEYS[String(kind || '').toLowerCase()]
  if (key) return t(key)
  return evidenceUiText(kind, 40) || t('evidence.kind')
}

function evidenceUiCounts(items) {
  var counts = { all: items.length }
  EVIDENCE_UI_FILTERS.forEach(function (filter) {
    if (filter.id !== 'all') counts[filter.id] = 0
  })
  items.forEach(function (item) {
    evidenceUiFilterIds(item).forEach(function (id) {
      counts[id] = (counts[id] || 0) + 1
    })
  })
  return counts
}

function evidenceUiIsPng(item) {
  var mime = String((item && item.mime) || '').toLowerCase()
  if (mime.indexOf('image/png') === 0) return true
  if (mime && mime.indexOf('image/') !== 0) return false
  var name = String((item && (item.file || item.originalName)) || '')
  return /\.png$/i.test(name)
}

function evidenceUiPreview(item) {
  if (!item) return ''
  var value = item.preview
  if (value === undefined || value === null) value = item.snippet
  if (value === undefined || value === null) value = item.text
  if (typeof value !== 'string') return ''
  return value.slice(0, EVIDENCE_UI_PREVIEW_MAX)
}

function evidenceUiLink(item) {
  var links = item && Array.isArray(item.links) ? item.links : []
  var finding = null
  links.forEach(function (link) {
    if (!link || finding) return
    if (String(link.type || '').toLowerCase() === 'finding') finding = link
  })
  return finding || links.filter(Boolean)[0] || null
}

function evidenceUiShortHash(value) {
  var text = String(value || '')
  return text.length > 12 ? text.slice(0, 12) : text
}

/** Host route served by the evidence vault; path-guarded server-side. */
function evidenceUiFileUrl(sessionId, id) {
  return '/dsh-redteam/evidence/file?sessionId=' +
    encodeURIComponent(sessionId === undefined || sessionId === null ? '' : String(sessionId)) +
    '&id=' + encodeURIComponent(id === undefined || id === null ? '' : String(id))
}

function evidenceUiPackageUrl(sessionId, id) {
  return '/dsh-redteam/evidence/package?sessionId=' +
    encodeURIComponent(sessionId === undefined || sessionId === null ? '' : String(sessionId)) +
    '&id=' + encodeURIComponent(id === undefined || id === null ? '' : String(id))
}

/** Download URL from the package result: a blob/absolute URL wins, else id. */
function evidenceUiPackageDownload(value, sessionId) {
  var direct = value && (value.blobUrl || value.downloadUrl || value.url)
  if (direct) {
    var text = String(direct)
    if (/^(blob:|https?:|\/)/.test(text)) return text
  }
  var id = value && (value.id || value.packageId)
  return evidenceUiPackageUrl(sessionId, id)
}

/** Trigger a download without touching the document root and without focus moves. */
function evidenceUiSaveFile(url) {
  if (!url || typeof document === 'undefined' || typeof document.createElement !== 'function') return
  try {
    var anchor = document.createElement('a')
    anchor.href = url
    anchor.download = ''
    anchor.rel = 'noopener noreferrer'
    if (typeof anchor.click === 'function') anchor.click()
  } catch (error) {
    /* the visible download link below remains available */
  }
}

RT.components.EvidenceDrawer = function EvidenceDrawer(props) {
  var p = props || {}
  var t = typeof p.t === 'function'
    ? p.t
    : function (key, vars) { return RT.t(p.lang || RT.lang, key, vars) }
  var React = RT.React
  var snapshotEvidence = (p.snapshot && p.snapshot.evidence) || null

  var localHook = React.useState(null)
  var localEvidence = localHook[0]
  var setLocalEvidence = localHook[1]
  var busyHook = React.useState('')
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var errorHook = React.useState('')
  var error = errorHook[0]
  var setError = errorHook[1]
  var filterHook = React.useState('all')
  var filter = filterHook[0]
  var setFilter = filterHook[1]
  var failedShotsHook = React.useState({})
  var failedShots = failedShotsHook[0]
  var setFailedShots = failedShotsHook[1]
  var copiedHook = React.useState('')
  var copied = copiedHook[0]
  var setCopied = copiedHook[1]
  var packageHook = React.useState(null)
  var packageInfo = packageHook[0]
  var setPackageInfo = packageHook[1]
  var noteOpenHook = React.useState(false)
  var noteOpen = noteOpenHook[0]
  var setNoteOpen = noteOpenHook[1]
  var noteTitleHook = React.useState('')
  var noteTitle = noteTitleHook[0]
  var setNoteTitle = noteTitleHook[1]
  var noteTextHook = React.useState('')
  var noteText = noteTextHook[0]
  var setNoteText = noteTextHook[1]
  var noteLinkHook = React.useState('')
  var noteLink = noteLinkHook[0]
  var setNoteLink = noteLinkHook[1]
  var noteBusyHook = React.useState(false)
  var noteBusy = noteBusyHook[0]
  var setNoteBusy = noteBusyHook[1]
  var noteErrorHook = React.useState('')
  var noteError = noteErrorHook[0]
  var setNoteError = noteErrorHook[1]
  var messageHook = React.useState(null)
  var message = messageHook[0]
  var setMessage = messageHook[1]
  var mounted = React.useRef(true)
  var tried = React.useRef(false)

  function requestList() {
    if (typeof p.act !== 'function') {
      setError(t('common.error'))
      return Promise.resolve()
    }
    setBusy('refresh')
    setError('')
    return p.act('evidenceList').then(function (response) {
      if (!mounted.current) return
      setBusy('')
      var value = evidenceUiResult(response)
      if (Array.isArray(value)) value = { items: value }
      if (value && value.ok === false) {
        setError(evidenceUiError(value) || t('common.error'))
        return
      }
      if (!value || typeof value !== 'object') {
        setError(t('common.error'))
        return
      }
      setLocalEvidence({
        items: Array.isArray(value.items) ? value.items.filter(Boolean) : [],
        count: evidenceUiNumber(value.count, undefined),
        bytes: evidenceUiNumber(value.bytes, undefined),
      })
      setError('')
    }, function (failure) {
      if (!mounted.current) return
      setBusy('')
      setError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function downloadPackage() {
    if (typeof p.act !== 'function' || busy === 'package') return
    setBusy('package')
    setError('')
    setPackageInfo(null)
    return p.act('evidencePackage').then(function (response) {
      if (!mounted.current) return
      setBusy('')
      var value = evidenceUiResult(response)
      if (value && value.ok === false) {
        setError(evidenceUiError(value) || t('common.error'))
        return
      }
      if (!value || typeof value !== 'object') {
        setError(t('common.error'))
        return
      }
      var url = evidenceUiPackageDownload(value, p.sessionId)
      setPackageInfo({
        url: url,
        bytes: evidenceUiNumber(value.bytes, undefined),
        count: evidenceUiNumber(value.count, undefined),
      })
      setMessage(null)
      evidenceUiSaveFile(url)
    }, function (failure) {
      if (!mounted.current) return
      setBusy('')
      setError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function markShotFailed(id) {
    if (!id) return
    setFailedShots(function (previous) {
      if (previous && previous[id]) return previous
      var next = Object.assign({}, previous || {})
      next[id] = true
      return next
    })
  }

  function copyHash(item) {
    if (!item || !item.sha256 || typeof RT.copyText !== 'function') return
    var key = item.id ? String(item.id) : String(item.sha256)
    RT.copyText(String(item.sha256)).then(function (ok) {
      if (!mounted.current) return
      if (ok) {
        setCopied(key)
        setError('')
      } else {
        setError(t('common.error'))
      }
    })
  }

  function openNote() {
    setNoteTitle('')
    setNoteText('')
    setNoteLink('')
    setNoteError('')
    setNoteOpen(true)
  }

  function closeNote() {
    setNoteOpen(false)
    setNoteError('')
  }

  function saveNote() {
    if (noteBusy || typeof p.act !== 'function') return
    var title = noteTitle.trim()
    var text = noteText.trim()
    var linkNodeId = noteLink.trim()
    if (!title || !text) return
    setNoteBusy(true)
    setNoteError('')
    p.act('evidenceAdd', {
      kind: 'note',
      title: title,
      text: text,
      linkNodeId: linkNodeId,
    }).then(function (response) {
      if (!mounted.current) return
      setNoteBusy(false)
      var value = evidenceUiResult(response)
      if (value && value.ok === false) {
        setNoteError(evidenceUiError(value) || t('common.error'))
        return
      }
      setNoteOpen(false)
      setNoteTitle('')
      setNoteText('')
      setNoteLink('')
      setMessage({ kind: 'ok', text: t('evidence.saved') })
      if (typeof p.onReload === 'function') p.onReload()
      else requestList()
    }, function (failure) {
      if (!mounted.current) return
      setNoteBusy(false)
      setNoteError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  React.useEffect(function () {
    mounted.current = true
    return function () { mounted.current = false }
  }, [])

  React.useEffect(function () {
    if (snapshotEvidence || localEvidence || tried.current) return
    tried.current = true
    requestList()
  }, [])

  var data = localEvidence || snapshotEvidence || {}
  var allItems = evidenceUiItems(data)
  var counts = evidenceUiCounts(allItems)
  var totalCount = evidenceUiNumber(data.count, allItems.length)
  var totalBytes = evidenceUiNumber(data.bytes, -1)
  if (totalBytes < 0) {
    totalBytes = allItems.reduce(function (sum, item) {
      return sum + evidenceUiNumber(item && item.bytes, 0)
    }, 0)
  }
  var visible = filter === 'all'
    ? allItems
    : allItems.filter(function (item) { return evidenceUiFilterIds(item).indexOf(filter) !== -1 })

  var refreshButton = h60(RT.Btn, {
    size: 'sm',
    variant: 'ghost',
    onClick: requestList,
    disabled: busy === 'refresh',
    title: t('common.refresh'),
    ariaLabel: t('common.refresh'),
  },
    h60(RT.Icon, { name: 'refresh' }),
    h60('span', null, t('common.refresh')),
  )

  var packageButton = h60(RT.Btn, {
    size: 'sm',
    variant: 'primary',
    onClick: downloadPackage,
    disabled: busy === 'package' || typeof p.act !== 'function',
    title: t('evidence.package'),
    ariaLabel: t('evidence.package'),
  },
    h60(RT.Icon, { name: 'download' }),
    h60('span', null, busy === 'package' ? t('evidence.packaging') : t('evidence.package')),
  )

  var addNoteButton = h60(RT.Btn, {
    size: 'sm',
    variant: 'ghost',
    onClick: openNote,
    disabled: typeof p.act !== 'function',
    title: t('evidence.addNote'),
    ariaLabel: t('evidence.addNote'),
  },
    h60(RT.Icon, { name: 'file' }),
    h60('span', null, t('evidence.addNote')),
  )

  var headerActions = h60('div', { className: 'rt-row', style: { gap: 4 } },
    refreshButton,
    packageButton,
  )

  var summaryRow = h60('div', {
    className: 'rt-row',
    role: 'status',
    'aria-live': 'polite',
    'aria-busy': busy ? 'true' : 'false',
    style: { flexWrap: 'wrap' },
  },
    h60('span', { className: 'rt-chip' }, t('evidence.count', { n: totalCount })),
    h60('span', { className: 'rt-chip' }, t('evidence.bytes', { size: RT.fmt.bytes(totalBytes) })),
    h60('span', { className: 'rt-spacer' }),
    addNoteButton,
  )

  var filterBar = h60('div', {
    className: 'rt-tabs',
    role: 'tablist',
    'aria-label': t('evidence.title'),
  },
    EVIDENCE_UI_FILTERS.map(function (definition) {
      var count = counts[definition.id] || 0
      var label = t(definition.key)
      return h60('button', {
        key: definition.id,
        type: 'button',
        role: 'tab',
        className: 'rt-tab',
        'aria-selected': filter === definition.id,
        'aria-label': label + ' ' + count,
        title: label + ' ' + count,
        onClick: function () { setFilter(definition.id) },
      }, label + ' ' + count)
    }),
  )

  function renderCard(item, index) {
    var id = item && item.id ? String(item.id) : ''
    var title = evidenceUiText(item && item.title, 160)
    var kind = String((item && item.kind) || '')
    var fileUrl = id ? evidenceUiFileUrl(p.sessionId, id) : ''
    var link = evidenceUiLink(item)
    var linkedId = link ? String(link.nodeId || '') : ''
    var sha = String((item && item.sha256) || '')
    var image = evidenceUiIsPng(item) && fileUrl && !(failedShots && failedShots[id])
    var preview = image ? '' : evidenceUiPreview(item)
    var flags = []
    if (item && item.sensitive) {
      flags.push(h60(RT.Badge, {
        key: 'sensitive',
        tone: 'danger',
        title: t('evidence.sensitive'),
      }, t('evidence.sensitive')))
    }
    if (item && item.redacted) {
      flags.push(h60(RT.Badge, {
        key: 'redacted',
        tone: 'safe',
        title: t('evidence.redacted'),
      }, t('evidence.redacted')))
    }

    return h60('div', {
      key: id || 'evidence-' + index,
      className: 'rt-item rt-col',
      role: 'listitem',
      style: { gap: 4 },
      'data-rt-evidence-card': 'true',
      'data-rt-evidence-id': id,
      'data-rt-evidence-kind': kind,
    },
      h60('div', { className: 'rt-row', style: { alignItems: 'flex-start', flexWrap: 'wrap' } },
        h60(RT.Icon, { name: image ? 'file' : 'shield', size: 13 }),
        h60('strong', { style: { wordBreak: 'break-word', minWidth: 0, flex: '1 1 120px' } }, title || '—'),
        h60('span', { className: 'rt-spacer' }),
        h60(RT.Badge, {
          tone: kind === 'screenshot' ? 'default' : kind === 'http' ? 'safe' : 'neutral',
          title: t('evidence.kind'),
        }, evidenceUiKindLabel(t, kind)),
      ),
      flags.length
        ? h60('div', { className: 'rt-row', style: { gap: 4, flexWrap: 'wrap' } }, flags)
        : null,
      item && item.target
        ? h60('div', { className: 'rt-row', style: { fontSize: 11, alignItems: 'flex-start' } },
          h60('span', { className: 'rt-dim', style: { flex: 'none' } }, t('evidence.target')),
          h60('span', {
            className: 'rt-mono rt-dim',
            style: { wordBreak: 'break-all', minWidth: 0, flex: '1 1 120px' },
          }, evidenceUiText(item.target, 160)),
        )
        : null,
      h60('div', { className: 'rt-row', style: { fontSize: 10.5, flexWrap: 'wrap' } },
        h60('span', { className: 'rt-dim' }, t('evidence.collected') + ' ' + RT.fmt.time(item && item.createdAt)),
        h60('span', { className: 'rt-dim' }, '·'),
        h60('span', { className: 'rt-dim' }, t('evidence.size') + ' ' + RT.fmt.bytes(item && item.bytes)),
      ),
      image
        ? h60('img', {
          src: fileUrl,
          alt: title || t('evidence.screenshots'),
          loading: 'lazy',
          onError: function () { markShotFailed(id) },
          style: {
            display: 'block',
            width: '100%',
            maxWidth: '100%',
            maxHeight: 220,
            objectFit: 'contain',
            borderRadius: 6,
            marginTop: 2,
            background: 'var(--dsw-alias-bg-layer-2)',
          },
        })
        : null,
      !image && preview
        ? h60('div', {
          className: 'rt-code',
          style: { maxHeight: 120, fontSize: 11, marginTop: 2 },
        }, preview)
        : null,
      !image && !preview
        ? h60('div', { className: 'rt-dim', style: { fontSize: 11 } }, t('evidence.noPreview'))
        : null,
      h60('div', { className: 'rt-row', style: { gap: 4, flexWrap: 'wrap' } },
        h60('span', { className: 'rt-dim', style: { fontSize: 10.5 } }, t('evidence.sha')),
        h60('span', {
          className: 'rt-mono',
          style: { fontSize: 10.5, wordBreak: 'break-all' },
          title: sha,
        }, sha ? evidenceUiShortHash(sha) : '—'),
        h60(RT.Btn, {
          size: 'sm',
          variant: 'ghost',
          onClick: function () { copyHash(item) },
          disabled: !sha,
          title: t('evidence.copyHash'),
          ariaLabel: t('evidence.copyHash'),
        },
          h60(RT.Icon, { name: 'copy', size: 12 }),
          h60('span', null, copied === (id || sha) ? t('evidence.copied') : t('evidence.copyHash')),
        ),
      ),
      h60('div', { className: 'rt-row', style: { gap: 4, flexWrap: 'wrap' } },
        h60('span', { className: 'rt-dim', style: { fontSize: 10.5 } }, t('evidence.linked')),
        h60('span', {
          className: 'rt-mono',
          style: { fontSize: 10.5, wordBreak: 'break-all' },
        }, linkedId || t('evidence.none')),
      ),
      h60('div', { className: 'rt-row', style: { marginTop: 2, flexWrap: 'wrap' } },
        h60('span', { className: 'rt-spacer' }),
        fileUrl
          ? h60('a', {
            className: 'rt-link',
            href: fileUrl,
            target: '_blank',
            rel: 'noopener noreferrer',
            'aria-label': t('evidence.open'),
          }, t('evidence.open'))
          : null,
        fileUrl
          ? h60('a', {
            className: 'rt-link',
            href: fileUrl,
            download: item && item.file ? String(item.file) : '',
            rel: 'noreferrer',
            'aria-label': t('evidence.download'),
          }, t('evidence.download'))
          : null,
      ),
    )
  }

  var listBlock
  if (allItems.length === 0) {
    listBlock = h60(RT.Empty, {
      icon: 'shield',
      title: t('evidence.empty'),
      hint: t('evidence.emptyHint'),
    })
  } else if (visible.length === 0) {
    listBlock = h60(RT.Empty, {
      icon: 'file',
      title: t('evidence.filterEmpty'),
    })
  } else {
    listBlock = h60('div', {
      className: 'rt-col',
      style: { gap: 8 },
      role: 'list',
      'aria-label': t('evidence.title'),
    }, visible.map(renderCard))
  }

  var packageNote = packageInfo && packageInfo.url
    ? h60('div', { className: 'rt-banner default', role: 'status' },
      h60(RT.Icon, { name: 'check' }),
      h60('span', { style: { flex: '1 1 140px', minWidth: 0 } }, t('evidence.packageReady')),
      h60('a', {
        className: 'rt-link',
        href: packageInfo.url,
        download: '',
        rel: 'noreferrer',
        'aria-label': t('evidence.download'),
      }, t('evidence.download')),
    )
    : null

  var messageBlock = message
    ? h60('div', {
      className: 'rt-banner ' + (message.kind === 'error' ? 'error' : 'default'),
      role: message.kind === 'error' ? 'alert' : 'status',
    }, message.text)
    : null

  var noteModal = noteOpen
    ? h60(RT.Modal, {
      title: t('evidence.noteTitle'),
      onClose: closeNote,
      footer: [
        h60(RT.Btn, {
          key: 'cancel',
          size: 'sm',
          variant: 'ghost',
          onClick: closeNote,
          title: t('common.cancel'),
          ariaLabel: t('common.cancel'),
        }, t('common.cancel')),
        h60(RT.Btn, {
          key: 'save',
          size: 'sm',
          variant: 'primary',
          onClick: saveNote,
          disabled: noteBusy || !noteTitle.trim() || !noteText.trim(),
          title: t('evidence.save'),
          ariaLabel: t('evidence.save'),
        }, t('evidence.save')),
      ],
    },
      noteError ? h60('div', { className: 'rt-banner error', role: 'alert' }, noteError) : null,
      h60(RT.Field, { label: t('evidence.noteTitle') },
        h60(RT.Input, {
          value: noteTitle,
          placeholder: t('evidence.noteTitle'),
          'aria-label': t('evidence.noteTitle'),
          onChange: function (event) { setNoteTitle(event.target.value) },
        }),
      ),
      h60(RT.Field, { label: t('evidence.noteText') },
        h60(RT.Textarea, {
          value: noteText,
          rows: 4,
          placeholder: t('evidence.noteText'),
          'aria-label': t('evidence.noteText'),
          onChange: function (event) { setNoteText(event.target.value) },
        }),
      ),
      h60(RT.Field, { label: t('evidence.selectFinding') },
        h60(RT.Input, {
          value: noteLink,
          placeholder: t('evidence.link'),
          'aria-label': t('evidence.selectFinding'),
          onChange: function (event) { setNoteLink(event.target.value) },
        }),
      ),
    )
    : null

  return h60(RT.Drawer, {
    title: t('evidence.title'),
    icon: 'shield',
    onClose: p.onClose,
    actions: headerActions,
  },
    error ? h60('div', { className: 'rt-banner error', role: 'alert' }, error) : null,
    messageBlock,
    packageNote,
    h60('div', { className: 'rt-col', style: { gap: 5 } },
      summaryRow,
      h60('div', { className: 'rt-dim', style: { fontSize: 11 } }, t('evidence.subtitle')),
    ),
    filterBar,
    listBlock,
    noteModal,
  )
}

/* ===== 70-topology.js ===== */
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

/* ===== 90-app.js ===== */
/* Red Team sidebar — application shell: layout, tabs, drawers and modals. */

var h90 = RT.h
var t90 = RT.t

/** Persisted panel language, independent of the rest of the IDE. */
function rtStoredLang() {
  try {
    var value = window.localStorage.getItem('dsh-redteam.lang')
    if (value === 'ru' || value === 'en') return value
  } catch (e) { /* localStorage may be unavailable */ }
  return RT.defaultLang || 'en'
}

/** Team task count for the tab badge; tolerant of raw state or a status snapshot. */
function rtTeamTaskCount(snapshot) {
  var source = (snapshot && (snapshot.teamStatus || snapshot.team)) || null
  var tasks = source && source.tasks
  if (Array.isArray(tasks)) return tasks.length
  if (tasks && typeof tasks === 'object') return Object.keys(tasks).length
  return 0
}

RT.TabBody = function (props) {
  var React = RT.React
  var sessionId = props && props.sessionId ? String(props.sessionId) : ''
  var langHook = React.useState(rtStoredLang())
  var lang = langHook[0]
  var setLang = langHook[1]
  var tabHook = React.useState('flow')
  var tab = tabHook[0]
  var setTab = tabHook[1]
  var phaseHook = React.useState(null)
  var phaseFilter = phaseHook[0]
  var setPhaseFilter = phaseHook[1]
  var nodeHook = React.useState(null)
  var selectedId = nodeHook[0]
  var setSelectedId = nodeHook[1]
  var drawerHook = React.useState(null)
  var drawer = drawerHook[0]
  var setDrawer = drawerHook[1]
  var modalHook = React.useState(null)
  var modal = modalHook[0]
  var setModal = modalHook[1]
  var findingHook = React.useState(null)
  var finding = findingHook[0]
  var setFinding = findingHook[1]
  var toolFilterHook = React.useState('')
  var toolFilter = toolFilterHook[0]
  var setToolFilter = toolFilterHook[1]
  var workerFilterHook = React.useState('')
  var workerFilter = workerFilterHook[0]
  var setWorkerFilter = workerFilterHook[1]
  var tabRefs = React.useRef({})
  var toast = RT.useToast()

  var live = RT.useSnapshot(sessionId, lang)
  var actions = RT.useActions(sessionId, live.replace)
  var snapshot = live.snapshot || {}
  var engagement = snapshot.engagement || {}
  var phases = snapshot.phases || []
  var pending = (snapshot.approvals || []).filter(function (item) { return item.status === 'pending' })
  var osintModel = RT.osintModel && typeof RT.osintModel.collect === 'function' ? RT.osintModel.collect(snapshot) : null
  var osintCount = osintModel && osintModel.items ? osintModel.items.length : 0

  RT.lang = lang

  function t(key, vars) { return t90(lang, key, vars) }

  // Adopt the engagement's language on first view when this browser has no
  // explicit preference yet.
  React.useEffect(function () {
    if (!snapshot.lang || snapshot.lang === lang) return
    var stored = null
    try { stored = window.localStorage.getItem('dsh-redteam.lang') } catch (e) { /* ignore */ }
    if (stored) return
    setLang(snapshot.lang)
    RT.applyLang(snapshot.lang)
  }, [snapshot.lang])

  function changeLang(next) {
    setLang(next)
    RT.applyLang(next)
    try { window.localStorage.setItem('dsh-redteam.lang', next) } catch (e) { /* ignore */ }
    if (sessionId) {
      actions.act('setLang', { lang: next }).catch(function () { /* preference still applies locally */ })
    }
  }

  function notify(kind, text) {
    toast.show({ kind: kind, text: text })
  }

  function act(action, payload) {
    return actions.act(action, payload)
  }

  function actWithToast(action, payload, successText) {
    return act(action, payload).then(function (response) {
      var message = response && response.result && response.result.message ? response.result.message : successText
      notify('ok', message || t('toast.saved'))
      return response
    }).catch(function (error) {
      notify('error', String(error.message || error))
      throw error
    })
  }

  var tabs = [
    { id: 'flow', label: t('tab.flow'), icon: 'graph' },
    { id: 'activity', label: t('tab.activity'), icon: 'list', count: (snapshot.toolRuns || []).length },
    { id: 'findings', label: t('tab.findings'), icon: 'shield', count: (snapshot.findings || []).length },
    { id: 'assets', label: t('tab.assets'), icon: 'globe', count: (snapshot.assets || []).length },
    { id: 'osint', label: t('tab.osint'), icon: 'globe', count: osintCount },
    { id: 'report', label: t('tab.report'), icon: 'file' },
    { id: 'team', label: t('tab.team'), icon: 'users', count: rtTeamTaskCount(snapshot) },
    { id: 'audit', label: t('tab.audit'), icon: 'book' },
  ]

  var nextPhase = snapshot.nextPhase && snapshot.nextPhase.id ? snapshot.nextPhase.id : null
  var canAdvance = Boolean(engagement.startedAt && nextPhase && nextPhase !== 'pre-engagement')
  var runningPhase = phases.filter(function (phase) { return phase.status === 'running' })[0] || null

  function onTabKeyDown(event) {
    var index = -1
    for (var cursor = 0; cursor < tabs.length; cursor += 1) {
      if (tabs[cursor].id === tab) { index = cursor; break }
    }
    var next = RT.nextTabIndex(tabs.length, index, event.key)
    if (next === null) return
    event.preventDefault()
    var nextId = tabs[next].id
    setTab(nextId)
    var node = tabRefs.current[nextId]
    if (node && typeof node.focus === 'function') node.focus()
  }

  function pane() {
    if (live.loading && !live.snapshot) {
      return h90(RT.Empty, { title: t('common.loading'), icon: 'refresh' })
    }
    if (live.error && !live.snapshot) {
      return h90(RT.Empty, { title: t('common.error'), hint: live.error },
        h90(RT.Btn, { size: 'sm', onClick: live.reload }, t('common.retry')),
      )
    }
    if (tab === 'activity') {
      return h90(RT.components.Activity, {
        snapshot: snapshot, lang: lang, phaseFilter: phaseFilter,
        onPhaseFilter: setPhaseFilter, toolFilter: toolFilter, onToolFilter: setToolFilter,
        workerFilter: workerFilter, onWorkerFilter: setWorkerFilter,
        onKill: function (run) {
          if (!window.confirm(t('activity.killConfirm'))) return
          actWithToast('killRun', { id: run.id }, t('activity.kill')).catch(function () {})
        },
        onSelectNode: setSelectedId,
      })
    }
    if (tab === 'findings') {
      return h90('div', null,
        h90(RT.components.Findings, {
          snapshot: snapshot, lang: lang,
          onScope: function () { setDrawer('scope') },
          onOpen: function (node) { setFinding(node) },
          onPromote: function (node) {
            actWithToast('promoteFinding', { id: node.id }, t('findings.promoted')).catch(function () {})
          },
        }),
      )
    }
    if (tab === 'assets') {
      return h90(RT.components.Assets, { snapshot: snapshot, lang: lang, onScope: function () { setDrawer('scope') } })
    }
    if (tab === 'osint') {
      return h90(RT.components.OsintResults, {
        snapshot: snapshot,
        lang: lang,
        onOpenServices: function () { setDrawer('osint') },
        onOpenNode: function (id) {
          setSelectedId(id)
          setTab('flow')
        },
        onReload: function () { live.reload() },
        onReport: function () {
          actWithToast('osintReport', {}, 'OSINT report generated.').catch(function () {})
        },
      })
    }
    if (tab === 'report') {
      return h90(RT.components.ReportPanel, {
        snapshot: snapshot, lang: lang, sessionId: sessionId, t: t,
        act: function (action, payload) { return act(action, payload) },
        onReload: function () { live.reload() },
      })
    }
    if (tab === 'team') {
      return h90(RT.components.TeamPanel, {
        snapshot: snapshot,
        lang: lang,
        t: t,
        busy: Boolean(actions.busy),
        act: act,
        onReload: function () { live.reload() },
      })
    }
    if (tab === 'audit') {
      return h90(RT.components.Audit, { snapshot: snapshot, lang: lang, t: t })
    }
    return h90('div', { style: { position: 'relative', minHeight: '100%' } },
      !engagement.startedAt ? h90(RT.components.StartPanel, {
        lang: lang, t: t,
        onStart: function () { setDrawer('scope') },
      }) : null,
      h90(RT.components.FlowGraph, {
        snapshot: snapshot,
        phaseFilter: phaseFilter,
        selectedId: selectedId,
        onSelect: setSelectedId,
        lang: lang,
      }),
      selectedId && RT.components.NodeInspector ? h90(RT.components.NodeInspector, {
        node: (snapshot.nodes || []).filter(function (node) { return node.id === selectedId })[0],
        snapshot: snapshot,
        lang: lang,
        onNavigate: function (id) { setSelectedId(id) },
        onClose: function () { setSelectedId(null) },
      }) : null,
    )
  }

  return h90('div', { className: 'rt-root', lang: lang },
    h90(RT.StyleTag),
    h90(RT.components.StatusBar, {
      snapshot: snapshot, lang: lang, busy: actions.busy,
      onLang: changeLang,
      onMode: function () { setModal({ kind: 'mode', next: engagement.mode === 'default' ? 'safe' : 'default' }) },
      onScope: function () { setDrawer('scope') },
      onTools: function () { setDrawer('tools') },
      onWordlists: function () { setDrawer('wordlists') },
      onOsint: function () { setDrawer('osint') },
      onBrowser: function () { setDrawer('browser') },
      onApi: function () { setDrawer('api') },
      onEvidence: function () { setDrawer('evidence') },
      onAudit: function () { setTab('audit') },
      onApprovals: function () { setDrawer('approvals') },
    }),
    h90('div', { className: 'rt-main' },
      h90(RT.components.PhaseStepper, {
        snapshot: snapshot, lang: lang, filter: phaseFilter,
        onFilter: setPhaseFilter,
        onSetPhase: function (phaseId, status, note) {
          var payload = { phase: phaseId, status: status }
          if (note !== undefined) payload.note = note
          var request = actWithToast('setPhase', payload, t('phase.status.' + status))
          // The toast already reports the failure; keep the done control's
          // fire-and-forget contract without an unhandled rejection.
          request.catch(function () {})
          return request
        },
      }),
      h90('div', { className: 'rt-content' },
        h90('div', { className: 'rt-narrow-phases' },
          h90('span', { className: 'rt-phase-chip', title: t('phase.title') },
            h90('span', { className: 'rt-dot', style: { background: runningPhase ? 'var(--dsw-alias-brand-primary,#4f8cff)' : 'var(--dsw-alias-state-idle-primary,#6b7280)' } }),
            runningPhase ? t('phase.' + runningPhase.id) : t('phase.title'),
          ),
          h90(RT.Select, {
            value: phaseFilter || '',
            onChange: function (event) { setPhaseFilter(event.target.value || null) },
            style: { width: 'auto' },
            'aria-label': t('phase.title'),
          },
            h90('option', { value: '' }, t('phase.clearFilter')),
            (phases || []).map(function (phase) {
              return h90('option', { key: phase.id, value: phase.id }, t('phase.' + phase.id))
            }),
          ),
        ),
        h90('div', {
          className: 'rt-tabs',
          role: 'tablist',
          'aria-label': t('tabs.label'),
          onKeyDown: onTabKeyDown,
        },
          tabs.map(function (item) {
            return h90('button', {
              key: item.id,
              type: 'button',
              role: 'tab',
              className: 'rt-tab',
              id: 'rt-tab-' + item.id,
              'aria-selected': tab === item.id,
              'aria-controls': 'rt-tabpanel-' + item.id,
              'aria-label': item.count ? item.label + ' (' + item.count + ')' : item.label,
              tabIndex: tab === item.id ? 0 : -1,
              ref: function (node) { tabRefs.current[item.id] = node },
              onClick: function () { setTab(item.id) },
            }, item.label, item.count
              ? h90('span', { className: 'rt-tab-count', 'aria-hidden': 'true' }, String(item.count))
              : null)
          }),
        ),
        h90('div', { className: 'rt-status-strip', role: 'group', 'aria-label': t('status.engagement') },
          h90(RT.Progress, { value: snapshot.progress || 0, title: t('status.progress') + ' ' + (snapshot.progress || 0) + '%' }),
          h90('span', { className: 'rt-progress-value' }, (snapshot.progress || 0) + '%'),
          runningPhase
            ? h90('span', { className: 'rt-phase-chip', title: t('phase.' + runningPhase.id) },
              h90('span', { className: 'rt-dot', style: { background: 'var(--dsw-alias-brand-primary,#4f8cff)' } }),
              t('phase.' + runningPhase.id))
            : null,
          h90('span', { className: 'rt-spacer' }),
          engagement.startedAt && !engagement.roe.accepted
            ? h90(React.Fragment, null,
              h90('span', { className: 'rt-warn rt-strip-note', title: t('roe.required') }, t('status.roeMissing')),
              h90(RT.Btn, { size: 'sm', onClick: function () { setDrawer('scope') } }, t('roe.accept')),
            )
            : canAdvance && engagement.roe.accepted && tab !== 'report' && tab !== 'audit'
              ? h90(RT.Btn, {
                size: 'sm',
                onClick: function () {
                  actWithToast('setPhase', { phase: nextPhase, status: 'running' }, t('phase.setRunning')).catch(function () {})
                },
              }, t('phase.advance') + ' → ' + t('phase.' + nextPhase))
              : null,
        ),
        h90('div', {
          className: 'rt-pane',
          role: 'tabpanel',
          id: 'rt-tabpanel-' + tab,
          'aria-labelledby': 'rt-tab-' + tab,
          tabIndex: 0,
        },
          h90(RT.ErrorBoundary, { key: tab, lang: lang }, pane()),
        ),
      ),
    ),

    drawer === 'scope' ? h90(RT.components.ScopeDrawer, {
      snapshot: snapshot, lang: lang, busy: actions.busy, t: t,
      onClose: function () { setDrawer(null) },
      act: act,
      onSaved: function () { setDrawer(null) },
    }) : null,
    drawer === 'tools' ? h90(RT.components.ToolManager, {
      snapshot: snapshot, lang: lang, t: t, act: act,
      onClose: function () { setDrawer(null) },
    }) : null,
    drawer === 'wordlists' ? h90(RT.components.Wordlists, {
      snapshot: snapshot, lang: lang, sessionId: sessionId, t: t, act: act,
      onClose: function () { setDrawer(null) },
      onReload: function () { live.reload() },
    }) : null,
    drawer === 'osint' ? h90(RT.components.Osint, {
      snapshot: snapshot, lang: lang, t: t, act: act,
      onClose: function () { setDrawer(null) },
    }) : null,
    drawer === 'browser' && RT.components.BrowserDrawer ? h90(RT.components.BrowserDrawer, {
      snapshot: snapshot, lang: lang, sessionId: sessionId, t: t, act: act,
      onClose: function () { setDrawer(null) },
      onReload: function () { live.reload() },
    }) : null,
    drawer === 'api' && RT.components.ApiDrawer ? h90(RT.components.ApiDrawer, {
      snapshot: snapshot, lang: lang, sessionId: sessionId, t: t, act: act,
      onClose: function () { setDrawer(null) },
      onReload: function () { live.reload() },
    }) : null,
    drawer === 'evidence' && RT.components.EvidenceDrawer ? h90(RT.components.EvidenceDrawer, {
      snapshot: snapshot, lang: lang, sessionId: sessionId, t: t, act: act,
      onClose: function () { setDrawer(null) },
      onReload: function () { live.reload() },
    }) : null,
    drawer === 'approvals' ? h90(RT.components.ApprovalsDrawer, {
      snapshot: snapshot, lang: lang, t: t,
      onClose: function () { setDrawer(null) },
      onResolve: function (id, decision) {
        actWithToast('resolveApproval', { id: id, decision: decision }, decision === 'deny' ? t('toast.denied') : t('toast.approved')).catch(function () {})
      },
    }) : null,

    pending.length > 0 ? h90(RT.components.ApprovalPrompt, {
      pending: pending, snapshot: snapshot, lang: lang, busy: Boolean(actions.busy),
      onResolve: function (id, decision) {
        actWithToast('resolveApproval', { id: id, decision: decision }, decision === 'deny' ? t('toast.denied') : t('toast.approved')).catch(function () {})
      },
    }) : null,

    modal && modal.kind === 'mode' ? h90(RT.components.ModeModal, {
      next: modal.next, lang: lang, busy: Boolean(actions.busy), t: t,
      onClose: function () { setModal(null) },
      onConfirm: function (next) {
        actWithToast('setMode', { mode: next }, t('toast.modeChanged')).then(function () {
          setModal(null)
        }).catch(function () { setModal(null) })
      },
    }) : null,

    finding ? h90(RT.components.FindingModal, {
      node: finding, lang: lang, t: t,
      onClose: function () { setFinding(null) },
      onVerify: function (node) {
        actWithToast('updateFinding', { id: node.id, status: 'verified' }, t('findings.verify')).then(function () {
          setFinding(function (prev) { return prev ? Object.assign({}, prev, { status: 'verified' }) : prev })
        }).catch(function () {})
      },
      onPromote: function (node) {
        actWithToast('promoteFinding', { id: node.id }, t('findings.promoted')).then(function () {
          setFinding(null)
        }).catch(function () {})
      },
    }) : null,

    toast.toast ? h90('div', { className: 'rt-toast ' + (toast.toast.kind === 'error' ? 'error' : 'ok'), role: 'status' },
      h90(RT.Icon, { name: toast.toast.kind === 'error' ? 'x' : 'check' }),
      h90('span', { className: 'rt-spacer' }, toast.toast.text),
      h90(RT.Btn, { size: 'sm', variant: 'ghost', onClick: toast.clear }, h90(RT.Icon, { name: 'x' })),
    ) : null,
  )
}

/* ===== 99-register.js ===== */
/* Red Team sidebar — registration into the native right Sidebar. */

var RT_TAB_ID = 'dsh-redteam/panel'
var RT_TAB_KIND = 'redteam'
RT.defaultLang = RT.defaultLang || 'en'

/** Guide-card glyph for the tab type. */
function RedTeamGlyph(props) {
  return RT.h(RT.Icon, { name: 'shield', size: (props && props.size) || 16 })
}

/**
 * Register the tab type, its body and live chip title, then open the panel
 * automatically for a session whose engagement is live (once per page load).
 */
function installRedTeamSurface(ctx) {
  var disposers = []

  if (ctx.locale && typeof ctx.locale.register === 'function') {
    try {
      var offLocale = ctx.locale.register('redteam', { en: RT.dicts.en, ru: RT.dicts.ru })
      if (typeof offLocale === 'function') disposers.push(offLocale)
    } catch (e) { /* the panel carries its own dictionaries */ }
  }

  if (ctx.slots && typeof ctx.slots.inject === 'function') {
    disposers.push(ctx.slots.inject('sidebar.right.pane.tab', function () {
      return ctx.slots.register({
        name: 'sidebar.right.pane.tab',
        key: RT_TAB_ID,
      }, RT.TabBody)
    }))
    disposers.push(ctx.slots.inject('sidebar.right.pane.tab.title', function () {
      return ctx.slots.register({
        name: 'sidebar.right.pane.tab.title',
        key: RT_TAB_ID,
      }, function RedTeamTitle() {
        return RT.t(RT.lang, 'app.title')
      })
    }))
  }

  var seat = ctx.inject(['sidebarRightTabs', 'sidebarRight'], function (injected) {
    var tabs = injected.get('sidebarRightTabs')
    var right = injected.get('sidebarRight')
    if (!tabs) return undefined

    var offType
    try {
      offType = tabs.register({
        id: RT_TAB_ID,
        kind: RT_TAB_KIND,
        title: function () { return RT.t(RT.lang, 'app.title') },
        guide: [{
          id: 'redteam',
          order: 18,
          title: function () { return RT.t(RT.lang, 'app.title') },
          description: function () { return RT.t(RT.lang, 'app.subtitle') },
          icon: RedTeamGlyph,
        }],
      })
    } catch (error) {
      console.warn('[dsh-redteam] tab type registration failed:', error)
      return undefined
    }

    var opened = new Set()
    var timer
    var unsubscribe
    var disposeType = function () {
      if (timer) clearInterval(timer)
      if (typeof unsubscribe === 'function') unsubscribe()
      if (typeof offType === 'function') offType()
    }

    // Auto-open once per session when the agent starts an engagement, so the
    // operator sees the live panel without hunting for it. A session the user
    // already closed stays closed for this page load.
    if (right && right.mounted && typeof right.mounted.getSnapshot === 'function' && typeof right.openTab === 'function') {
      var check = function () {
        var id
        try { id = right.mounted.getSnapshot() } catch (e) { return }
        if (!id) return
        var key = String(id)
        if (opened.has(key)) return
        fetch('/dsh-redteam/state?sessionId=' + encodeURIComponent(key), { cache: 'no-store' })
          .then(function (response) { return response.ok ? response.json() : null })
          .then(function (snapshot) {
            if (!snapshot) return
            // A pending Safe-mode decision is safety-critical: reveal the panel
            // even if the operator closed it, once per pending request.
            var pending = (snapshot.approvals || []).filter(function (item) { return item.status === 'pending' })[0]
            if (pending) {
              if (pending.id === lastApproval) return
              lastApproval = pending.id
              try { right.openTab(RT_TAB_KIND) } catch (error) { /* no mounted surface yet */ }
              return
            }
            if (!snapshot.engagement || !snapshot.engagement.startedAt) return
            if (opened.has(key)) return
            opened.add(key)
            try { right.openTab(RT_TAB_KIND) } catch (error) { /* no mounted surface yet */ }
          })
          .catch(function () { /* Host not reachable yet */ })
      }
      check()
      try {
        if (typeof right.mounted.subscribe === 'function') unsubscribe = right.mounted.subscribe(check)
      } catch (e) { /* observable without subscribe */ }
      timer = setInterval(check, 8000)
      if (timer && timer.unref) timer.unref()
    }

    return disposeType
  })
  if (typeof seat === 'function') disposers.push(seat)

  return function () {
    for (var index = disposers.length - 1; index >= 0; index -= 1) {
      try { disposers[index]() } catch (e) { /* already released */ }
    }
  }
}

return {
  inject: ['slots', 'locale', 'sidebarRightTabs', 'sidebarRight'],
  apply: function (ctx) {
    // Start in the language the rest of the UI uses unless the operator already
    // chose one for this panel.
    try {
      if (ctx.locale && typeof ctx.locale.getLocale === 'function') {
        var current = ctx.locale.getLocale()
        var id = current && (current.id || current.locale)
        if (id && String(id).toLowerCase().indexOf('ru') === 0) RT.defaultLang = 'ru'
      }
    } catch (e) { /* locale service may not be ready */ }

    var dispose = installRedTeamSurface(ctx)
    ctx.effect(function () { return dispose })
  },
}

  },
});

/**
 * Host-side localized messages. The Client carries its own UI dictionary; this
 * module covers tool results, API errors, phase names and report-independent
 * system text, so a Russian operator sees Russian wherever the Host speaks.
 */

const EN = {
  'phase.pre-engagement': 'Pre-engagement & scoping',
  'phase.recon': 'Reconnaissance',
  'phase.enumeration': 'Enumeration',
  'phase.vulnerability-analysis': 'Vulnerability analysis',
  'phase.exploitation': 'Exploitation',
  'phase.privilege-escalation': 'Privilege escalation',
  'phase.lateral-movement': 'Lateral movement',
  'phase.post-exploitation': 'Post-exploitation & exfiltration',
  'phase.reporting': 'Reporting',
  'status.pending': 'pending',
  'status.running': 'running',
  'status.done': 'done',
  'status.blocked': 'blocked',
  'status.skipped': 'skipped',
  'severity.critical': 'Critical',
  'severity.high': 'High',
  'severity.medium': 'Medium',
  'severity.low': 'Low',
  'severity.info': 'Info',
  'error.no-session': 'This tool needs an active session.',
  'error.scope-required': 'Add at least one target, CIDR or domain to the scope before starting an engagement.',
  'error.roe-required': 'The operator must confirm the Rules of Engagement and authorization before this action.',
  'error.unknown-action': 'Unknown action.',
  'error.phase-order': 'Phase order violation: {reason}',
  'error.docker-unavailable': 'Docker is not available to this user, so the Kali container cannot run. Install/remove requires the container. {hint}',
  'error.host-fallback-disabled': 'The Kali container is unavailable and host fallback is disabled.',
  'error.tool-missing': 'Tool "{tool}" is not installed in the active runtime.',
  'error.approval-timeout': 'The approval request expired after {seconds}s without an operator decision.',
  'error.approval-denied': 'The operator denied this action. Choose an alternative or abandon the intent.',
  'error.bad-package': 'Invalid package name.',
  'error.completion-incomplete': 'Engagement is not complete: open phases: {phases}. Mark each phase done or skipped with a reason, then call pentest_complete_engagement.',
  'ok.completed': 'Engagement completed; final report: {file}',
  'ok.engagement-updated': 'Engagement details updated.',
  'error.out-of-scope': 'URL is outside the accepted engagement scope: {url}',
  'error.loopback-runtime': 'Refusing to target the Host loopback address from the Docker container: the container cannot reach Host services on localhost. Use an address reachable from the container, or run in host mode.',
  'error.osint-not-configured': 'Service "{service}" is not configured. Add its API key in the OSINT drawer.',
  'error.rate-limited': 'The service rate limit was reached. Retry later or use a free alternative.',
  'ok.started': 'Engagement "{name}" started.',
  'ok.scope': 'Scope updated.',
  'ok.roe': 'Rules of Engagement accepted.',
  'ok.mode': 'Mode set to {mode}.',
  'ok.phase': 'Phase {phase} is now {status}.',
  'ok.goal': 'Goal added.',
  'ok.intent': 'Intent added.',
  'ok.fact': 'Fact added.',
  'ok.finding': 'Finding added.',
  'ok.asset': 'Asset added.',
  'ok.tool-run': '{tool} finished with exit code {code} in {duration}.',
  'ok.approved': 'Approved by operator.',
  'ok.denied': 'Denied by operator.',
  'ok.installed': '{package} installed.',
  'ok.removed': '{package} removed.',
  'ok.report': 'Report generated: {file}',
  'summary.next-phase': 'Next phase: {phase}',
  'summary.progress': 'Progress: {percent}%',
  'summary.mode': 'Mode: {mode}',
  'summary.findings': 'Findings: {count}',
  'summary.tools': 'Tools available: {count}',
}

const RU = {
  'phase.pre-engagement': 'Подготовка и скоуп',
  'phase.recon': 'Разведка',
  'phase.enumeration': 'Перечисление',
  'phase.vulnerability-analysis': 'Анализ уязвимостей',
  'phase.exploitation': 'Эксплуатация',
  'phase.privilege-escalation': 'Повышение привилегий',
  'phase.lateral-movement': 'Горизонтальное перемещение',
  'phase.post-exploitation': 'Постэксплуатация и выгрузка',
  'phase.reporting': 'Отчётность',
  'status.pending': 'ожидает',
  'status.running': 'выполняется',
  'status.done': 'завершена',
  'status.blocked': 'заблокирована',
  'status.skipped': 'пропущена',
  'severity.critical': 'Критическая',
  'severity.high': 'Высокая',
  'severity.medium': 'Средняя',
  'severity.low': 'Низкая',
  'severity.info': 'Информационная',
  'error.no-session': 'Для этого инструмента нужна активная сессия.',
  'error.scope-required': 'Добавьте хотя бы одну цель, подсеть или домен в скоуп до начала работ.',
  'error.roe-required': 'Оператор должен подтвердить Rules of Engagement и авторизацию до этого действия.',
  'error.unknown-action': 'Неизвестное действие.',
  'error.phase-order': 'Нарушен порядок фаз: {reason}',
  'error.docker-unavailable': 'Docker недоступен этому пользователю, контейнер Kali запустить нельзя. Установка и удаление требуют контейнер. {hint}',
  'error.host-fallback-disabled': 'Контейнер Kali недоступен, а резервный режим на хосте отключён.',
  'error.tool-missing': 'Инструмент «{tool}» не установлен в активной среде.',
  'error.approval-timeout': 'Запрос на подтверждение истёк через {seconds} с без решения оператора.',
  'error.approval-denied': 'Оператор отклонил действие. Выберите альтернативу или откажитесь от интента.',
  'error.bad-package': 'Недопустимое имя пакета.',
  'error.completion-incomplete': 'Работы не завершены: открытые фазы: {phases}. Отметьте каждую фазу done или skipped с причиной, затем вызовите pentest_complete_engagement.',
  'ok.completed': 'Работы завершены; итоговый отчёт: {file}',
  'ok.engagement-updated': 'Параметры работ обновлены.',
  'error.out-of-scope': 'URL вне принятого скоупа работ: {url}',
  'error.loopback-runtime': 'Адрес loopback хоста недоступен из контейнера Docker: контейнер не может обратиться к службам хоста через localhost. Укажите адрес, доступный из контейнера, или работайте в режиме хоста.',
  'error.osint-not-configured': 'Сервис «{service}» не настроен. Добавьте API-ключ в панели OSINT.',
  'error.rate-limited': 'Достигнут лимит сервиса. Повторите позже или используйте бесплатную альтернативу.',
  'ok.started': 'Работы «{name}» начаты.',
  'ok.scope': 'Скоуп обновлён.',
  'ok.roe': 'Rules of Engagement приняты.',
  'ok.mode': 'Режим: {mode}.',
  'ok.phase': 'Фаза {phase}: {status}.',
  'ok.goal': 'Цель добавлена.',
  'ok.intent': 'Интент добавлен.',
  'ok.fact': 'Факт добавлен.',
  'ok.finding': 'Находка добавлена.',
  'ok.asset': 'Актив добавлен.',
  'ok.tool-run': '{tool} завершён с кодом {code} за {duration}.',
  'ok.approved': 'Подтверждено оператором.',
  'ok.denied': 'Отклонено оператором.',
  'ok.installed': '{package} установлен.',
  'ok.removed': '{package} удалён.',
  'ok.report': 'Отчёт сформирован: {file}',
  'summary.next-phase': 'Следующая фаза: {phase}',
  'summary.progress': 'Прогресс: {percent}%',
  'summary.mode': 'Режим: {mode}',
  'summary.findings': 'Находок: {count}',
  'summary.tools': 'Доступно инструментов: {count}',
}

const DICTS = { en: EN, ru: RU }

/** Translate one host message. Unknown languages fall back to English. */
export function t(lang, key, vars = {}) {
  const dict = DICTS[lang] ?? EN
  let text = dict[key] ?? EN[key] ?? key
  for (const [name, value] of Object.entries(vars)) {
    text = text.replaceAll(`{${name}}`, String(value))
  }
  return text
}

/** Localized phase name. */
export function phaseName(lang, id) {
  return t(lang, `phase.${id}`, {})
}

/** Normalize a language tag to one this plugin ships. */
export function normalizeLang(value) {
  return String(value ?? '').toLowerCase().startsWith('ru') ? 'ru' : 'en'
}

export function hasDict(lang) {
  return Object.hasOwn(DICTS, lang)
}

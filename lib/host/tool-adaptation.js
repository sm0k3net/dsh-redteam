// Adaptive retry policy for timed-out scanners.
//
// Pure functions: no clock, no process, no state. The engine applies the
// returned argv/timeout only for bounded, non-destructive reconnaissance and
// analysis tools; exploitation tools never get an automatic retry.

const SAFE_RETRY = new Set([
  'nmap', 'gobuster', 'ffuf', 'nikto', 'nuclei', 'katana', 'httpx',
  'subfinder', 'amass', 'dnsx', 'whatweb', 'wpscan', 'arjun',
])

export const RETRYABLE = Object.freeze([...SAFE_RETRY])

function has(args, flag) { return args.includes(flag) }
function valueOf(args, flag) {
  const i = args.indexOf(flag)
  return i >= 0 && i + 1 < args.length ? args[i + 1] : null
}
function without(args, flags) {
  const out = []
  for (let i = 0; i < args.length; i += 1) {
    if (flags.includes(args[i])) { i += 1; continue }
    out.push(args[i])
  }
  return out
}

/** Correct flags that are invalid on the installed tool version. */
export function normalizeArgs(tool, inputArgs) {
  const args = [...inputArgs]
  const changes = []
  if (tool === 'katana') {
    const i = args.indexOf('-k')
    if (i >= 0) { args.splice(i, 1); changes.push('removed unsupported -k') }
  }
  if (tool === 'httpx' && has(args, '-silent')) {
    for (const flag of ['-v', '--verbose']) {
      const i = args.indexOf(flag)
      if (i >= 0) { args.splice(i, 1); changes.push(`removed incompatible ${flag} with -silent`) }
    }
  }
  return { args, changes }
}

/**
 * Build a slower, lower-concurrency argv after a timeout.
 * Returns null when the tool is not retryable or no concrete adjustment exists.
 */
const EVASION_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36'

export function adaptiveRetry(tool, inputArgs, outcome = {}) {
  if (!SAFE_RETRY.has(tool)) return null
  const failed = new Set(outcome.incompleteFlags || [])
  let args = [...inputArgs]
  const changes = []
  if (tool === 'gobuster') {
    args = without(args, ['-t', '--threads', '--delay'])
    args.push('-t', '2', '--delay', '250ms')
    if (!has(args, '--timeout')) args.push('--timeout', '45s')
    changes.push('threads 2, delay 250ms, timeout 45s')
  } else if (tool === 'ffuf') {
    args = without(args, ['-t', '-rate'])
    args.push('-t', '2', '-rate', '5')
    changes.push('threads 2, rate 5')
  } else if (tool === 'nuclei') {
    args = without(args, ['-rate-limit', '-concurrency', '-bulk-size'])
    args.push('-rate-limit', '3', '-concurrency', '3', '-bulk-size', '5')
    changes.push('rate 3, concurrency 3')
  } else if (tool === 'nikto') {
    args = without(args, ['-maxtime'])
    args.push('-maxtime', '120s')
    changes.push('maxtime 120s')
  } else if (tool === 'katana') {
    args = without(args, ['-d', '-timeout'])
    args.push('-d', '1', '-timeout', '20')
    changes.push('depth 1, timeout 20')
  } else if (tool === 'httpx') {
    args = without(args, ['-timeout', '-rl'])
    args.push('-timeout', '20', '-rl', '5')
    changes.push('timeout 20, rate 5')
  } else if (tool === 'nmap') {
    args = without(args, ['-T', '--max-rate', '--min-rate'])
    args.push('-T2', '--max-rate', '100')
    changes.push('T2, max-rate 100')
  } else if (tool === 'sqlmap') {
    args = without(args, ['--timeout', '--threads'])
    args.push('--timeout', '20', '--threads', '1')
    changes.push('timeout 20, one thread')
  } else if (tool === 'subfinder' || tool === 'amass' || tool === 'dnsx') {
    changes.push('extended timeout only')
  } else {
    return null
  }
  if (outcome.waf === true || failed.has('waf')) {
    changes.push('WAF/rate-limit signal observed')
    if (tool === 'gobuster') { args = without(args, ['-a']); args.push('-a', EVASION_UA, '--delay', '500ms') }
    if (tool === 'nuclei') args.push('-H', `User-Agent: ${EVASION_UA}`)
    if (tool === 'httpx') args.push('-H', `User-Agent: ${EVASION_UA}`)
    if (tool === 'ffuf') args.push('-H', `User-Agent: ${EVASION_UA}`)
    changes.push('rotated user-agent and slowed requests')
  }
  return {
    args,
    changes,
    timeoutMs: Math.min(300000, Math.max(60000, Number(outcome.timeoutMs) > 0 ? Number(outcome.timeoutMs) * 2 : 120000)),
  }
}

/** Do not auto-retry destructive or evidence-mutating tools. */
export function isRetryable(tool) {
  return SAFE_RETRY.has(tool)
}

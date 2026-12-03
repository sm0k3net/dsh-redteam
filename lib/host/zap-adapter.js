// Adapter that lets the pure ZAP runner use the Kali container.
export function createZapAdapter({ kali, log = () => {} } = {}) {
  if (!kali || typeof kali.exec !== 'function') throw new Error('ZAP adapter requires the Kali executor.')
  return {
    async exec(argv, opts = {}) {
      const command = Array.isArray(argv) ? argv.map(value => String(value)).join(' ') : String(argv)
      if (opts.background === true) {
        const res = await kali.exec(['sh', '-c', `nohup ${command} >/tmp/dsh-zap.log 2>&1 & echo $!`], { timeoutMs: 15000, tool: 'zap' })
        return { exitCode: res.exitCode, stdout: res.stdout, stderr: res.stderr, pid: String(res.stdout || '').trim() || undefined }
      }
      const res = await kali.exec(argv, { timeoutMs: opts.timeoutMs || 60000, tool: 'zap' })
      return { exitCode: res.exitCode, stdout: res.stdout, stderr: res.stderr }
    },
    async http({ method = 'GET', url, timeoutMs = 10000, headers = {}, body } = {}) {
      const args = ['curl', '-sS', '-m', String(Math.max(1, Math.ceil(timeoutMs / 1000))), '-X', String(method).toUpperCase(), '-w', '\\n%{http_code}', url]
      for (const [key, value] of Object.entries(headers || {})) args.push('-H', `${key}: ${value}`)
      if (body !== undefined) args.push('--data-binary', typeof body === 'string' ? body : JSON.stringify(body))
      const res = await kali.exec(args, { timeoutMs: timeoutMs + 5000, tool: 'curl' })
      const lines = String(res.stdout || '').split('\n')
      const status = Number(lines.pop()) || 0
      const text = lines.join('\n')
      let json
      try { json = JSON.parse(text) } catch { json = undefined }
      return { status, text, json }
    },
    async kill(pid) {
      if (!pid) return
      try { await kali.exec(['sh', '-c', `kill -TERM ${String(pid).replace(/[^0-9]/g, '')} 2>/dev/null || true`], { timeoutMs: 5000, tool: 'kill' }) } catch (error) { log(String(error?.message ?? error)) }
    },
    now: () => Date.now(),
    sleep: ms => new Promise(resolve => setTimeout(resolve, ms)),
  }
}

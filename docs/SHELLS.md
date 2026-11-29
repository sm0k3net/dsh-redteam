# Shells, listeners and shellcoding

`lib/host/shells.js` is the deterministic planning companion to the exploitation loop. It turns
an authorized shell-workflow request into a bounded plan — direction, transport, listener,
payload patterns, stabilization, cleanup and evidence — and classifies the observations the
engine later collects.

The module is **pure**. It never executes a command, opens a socket, reads the clock, generates
random ids or mutates its input. Every payload entry is a concise command pattern with
placeholders and a `lab/authorized` label; no attacker infrastructure and no working shellcode is
embedded here. The engine remains the only component that calls `pentest_exec`.

See also [SAFETY.md](SAFETY.md), [EXPLOITATION.md](EXPLOITATION.md), [TOOLS.md](TOOLS.md) and the
PTES phase order in [ARCHITECTURE.md](ARCHITECTURE.md).

## API at a glance

| Function | Purpose |
|---|---|
| `buildShellPlan(input)` | Validate scope/guardrails and materialize the full workflow plan |
| `selectListener(input)` | Choose and describe nc / socat / msfconsole / HTTP with command patterns |
| `classifyShellOutcome(observation)` | Map a real result to an outcome, stop flag and next action |
| `shellStabilization(input)` | Build the PTY-stabilization sequence with fallbacks |
| `summarizeShellPlan(plan, observations)` | Deterministic, redacted status summary for reporting |
| `buildShellSubagentPrompt(input)` | Two-role delegation structure and ready-to-use prompts |

Exported frozen data: `SHELL_CAPS`, `SHELL_DIRECTIONS`, `SHELL_TRANSPORTS`, `SHELL_STAGES`,
`SHELL_ARCHITECTURES`, `SHELL_ENCODERS`, `SHELL_PAYLOAD_TEMPLATES`, `SHELLCODE_CONSTRAINTS`,
`SHELL_OUTCOMES`, `SHELL_GUARDRAILS`, `SHELL_FORBIDDEN_INTENTS`.

## Safe checklist

Only run this workflow against a system you own or are explicitly authorized to test. The module
enforces the mechanical checks; the operator remains responsible for authorization.

Before planning:

- [ ] Engagement is active and the Rules of Engagement are accepted.
- [ ] The target is a single host inside the accepted scope; exclusions win.
- [ ] The target is not a metadata/cloud-credential endpoint (`169.254.169.254`, `metadata.*`).
- [ ] The action is classed **exploitation**, so Safe mode needs an operator approval.
- [ ] The objective is an ephemeral shell, not persistence, a worm, a destructive payload or
      credential theft — those are rejected before a plan exists.
- [ ] The listener host is an explicit lab address; public listeners need explicit opt-in.
- [ ] Custom shellcode has a successful isolated lab run and its evidence id.

During the run:

- [ ] Bind the listener to the explicit host shown; never use `0.0.0.0`, `::` or `*`.
- [ ] Generate the payload in the lab, record its argv, byte length and SHA-256, and confirm it
      matches the lab-verified artifact before delivery.
- [ ] One target, one attempt at a time; stop on instability, detection or scope drift.
- [ ] Do not use third-party hosts or real attacker infrastructure.
- [ ] Stabilize only as needed; do not escalate beyond the stated objective.

After the run:

- [ ] Close every session and stop the listener/handler/staging server.
- [ ] Confirm the port is closed and the artifact hash is in the evidence record.
- [ ] Remove payloads, stagers, certificates, staging directories and named pipes.
- [ ] Restore the target and the operator terminal; confirm no persistence was left.
- [ ] Link a short redacted transcript to the finding, then close the task.

A denied approval is final — do not retry it or try to bypass the gate.

## Direction: bind vs reverse

| | Reverse | Bind |
|---|---|---|
| Who listens | Operator | Target payload |
| Target needs | Outbound egress to the listener | Inbound access to the bind port |
| Exposure | Operator listener | A listener on the target |
| Default | Yes | Only when egress is blocked/restricted |
| Extra guardrail | Explicit listener binding | Explicit target interface; close the port |

`buildShellPlan` accepts `direction: 'auto' | 'reverse' | 'bind'` plus optional
`egress`/`inbound` hints (`open`, `restricted`, `blocked`, `filtered`, `closed`, `unknown`):

- egress blocked and inbound not closed → **bind**;
- inbound filtered/closed → **reverse**;
- egress restricted and inbound open → **bind**;
- otherwise **reverse**;
- egress blocked with inbound closed → rejected (no viable direction).

The rationale is stored in `plan.directionRationale`.

## Transport matrix

| Transport | Default port | Encrypted | Reliability | Detection | Bandwidth | Listener hint | Notes |
|---|---|---|---|---|---|---|---|
| `tcp` | 4444 | no | high | medium | high | nc | Simplest, fastest to stabilize |
| `tls` | 4443 | yes | medium | medium | high | socat | Short-lived lab certificate; verification disabled |
| `http` | 8080 | no | medium | low | medium | http | Staging/beacon; needs stage-aware handler |
| `https` | 8443 | yes | medium | low | medium | http | TLS staging; needs TLS-capable handler |
| `dns` | 53 | no | low | low | very-low | msfconsole | Last resort; needs a compatible authorized tunnel pair |

HTTP/HTTPS defaults to a **staged** artifact; TCP/TLS default to **stageless**. An explicit
`stageless`/`staged` is honoured unless it conflicts with the listener (see below).

## Staged vs stageless

| | Stageless | Staged |
|---|---|---|
| Artifact | One self-contained payload | Small stager + fetched stage |
| Listener | nc, socat, msfconsole | msfconsole multi/handler or HTTP staging server |
| Reliability | higher | lower: depends on the second-stage fetch |
| Size | larger | smaller initial transfer |

A staged payload with `listener: 'nc'` or `'socat'` is rejected; when the listener was left on
`auto`, the plan upgrades it to `msfconsole` instead of failing silently.

## Listeners

`selectListener` builds command **patterns**, not a running process. Every command records
`purpose`, `runOn` (`operator`/`target`), and a note.

| Type | Shape | Guardrail |
|---|---|---|
| `nc` | `nc -lvnp <port> -s <host>` + `ss -ltnp` verify | Explicit `-s` binding; reject wildcards |
| `socat` | `socat TCP-LISTEN:<port>,bind=<host>,reuseaddr,fork -` or `OPENSSL-LISTEN` | Explicit `bind=`; lab certificate |
| `msfconsole` | `msfconsole -q -x "use exploit/multi/handler; set PAYLOAD …; set LHOST …"` | Handler is the listener; stop with `jobs -K` |
| `http` | `python3 -m http.server <port> --bind <host>` + handler | Serves only the generated lab stage |

Reverse listeners default to loopback (`127.0.0.1`). A public address requires an explicit
`listenerHost` **and** `allowPublicListener: true`; the plan then carries a high-severity warning.
Wildcard bindings are always rejected. Bind listeners report `exposure: 'target'`, describe the
operator's connect command (`nc -nv <target> <port>`, `socat - TCP:…`) and are limited to
TCP/TLS. Coherence is enforced: TLS needs `socat` (nc is plaintext), HTTP(S) transport needs the
`http` staging listener or the `msfconsole` handler, and an `http` listener requires an HTTP(S)
transport. The target is canonicalized to the validated host, so a URL path or port suffix can
never leak into a listener command.

## Payload patterns

`SHELL_PAYLOAD_TEMPLATES` contains concise placeholders-only patterns for:

- **msfvenom** — Linux/Windows TCP, HTTP/HTTPS staged and bind payloads;
- **nc** — `-e` and mkfifo variants;
- **socat** — TCP, TLS, explicit bind;
- **bash** — `/dev/tcp` one-liner;
- **python**, **perl**, **php** — interpreter reverse shells;
- **powershell** — TCP and HTTP cradle patterns;
- **dns** — authorized tunnel client pattern.

Placeholders: `{{LHOST}}`, `{{LPORT}}`, `{{BIND_HOST}}`, `{{BIND_PORT}}`, `{{OUTFILE}}`,
`{{FIFO}}`, `{{STAGE}}`, `{{DNS_ZONE}}`, `{{CERT}}`, `{{KEY}}`, `{{ITERATIONS}}`.

The plan marks each template `applicable` for its direction/platform/transport/stage, lists
`selected` ids and a `primary`, and includes only the families that fit. The catalog is a planning
reference: substitute placeholders from the approved lab plan, never with values from a third
party.

### Worked example (placeholders resolved for one lab)

```js
import { buildShellPlan } from './lib/host/shells.js'

const plan = buildShellPlan({
  target: 'lab.example.test',
  scope: { targets: ['lab.example.test'], domains: ['lab.example.test'], cidrs: [], exclusions: [] },
  direction: 'auto',
  transport: 'tcp',
  listener: 'auto',
  listenerHost: '10.20.30.5',
  listenerPort: 4444,
  objective: 'Prove an ephemeral shell on the authorized lab host',
  includeDelegation: false,
})

plan.direction          // 'reverse'
plan.stage              // 'stageless'
plan.listener.type      // 'nc'
plan.listener.commands  // nc -lvnp 4444 -s 10.20.30.5, then ss -ltnp
plan.payload.selected   // msfvenom/nc/bash/socat/python/perl/php patterns
plan.approval.class     // 'exploitation'
```

No command is executed by this call; `plan.listener.commands` are patterns for the operator or
the engine's approval flow.

## Shellcoding notes

`SHELLCODE_CONSTRAINTS` records what a shellcode artifact must respect. The module never emits
or assembles shellcode.

| Arch | Syscall | Registers |
|---|---|---|
| x64 Linux | `syscall` | `rax` number; `rdi, rsi, rdx, r10, r8, r9` args |
| x64 Windows | `syscall` via NTDLL | `rcx, rdx, r8, r9`; shadow space + 16-byte alignment |
| x86 Linux | `int 0x80`/`sysenter` | `eax` number; `ebx, ecx, edx, esi, edi, ebp` args |
| arm64 Linux | `svc 0` | `x8` number; `x0-x5` args |

Constraints and mitigations:

- **Null/forbidden bytes** — validate the final buffer, not the source; avoid `0x00`, newline,
  carriage return and space when the channel is line- or argument-based.
- **Encoders** — only a bad-character workaround in an authorized lab. `x86/shikata_ga_nai`,
  `x86/alpha_mixed` and `x64/xor_dynamic` are recorded with an explicit "not an AV-evasion
  promise" caveat.
- **Payload size** — `payloadSize` must fit 1..4096 bytes; `recommendedBytes` is 512. The plan
  records whether the size is within budget.
- **ASLR** — never hard-code addresses; derive them at runtime or document why an isolated lab
  image disables ASLR.
- **NX/DEP** — stack and heap are non-executable; do not assume stack execution.
- **PIE** — prefer position-independent code and relative addressing.
- **Stack canaries** — do not brute-force them; stop and reassess.

Testing harness (lab-only):

1. Emit/assemble into a scratch file in an isolated lab VM.
2. Prove entry behaviour with a harmless marker, never a live target.
3. Run under a debugger; confirm registers, stack, length and forbidden bytes.
4. Exercise against the same OS/architecture as the in-scope asset, then hash the tested file.
5. Test the failure paths: wrong arch, missing dependency, blocked egress and cleanup.

`buildShellPlan({ shellcode: 'custom' })` is rejected unless the caller supplies
`lab: { verified: true, evidenceId: '…' }`. The resulting section keeps
`labFirstRequired: true` and the recorded evidence id.

## Outcome classification

`classifyShellOutcome` returns `{ outcome, confidence, signals, stop, nextAction, note }`.

| Outcome | Meaning | Next action | Stops? |
|---|---|---|---|
| `shell` | Session shows the in-scope identity | `stabilize` | no |
| `partial` | Session exists, identity unconfirmed | `run-identity-check` | no |
| `no-connection` | Nothing connected | `verify-listener` | no |
| `closed` | Refused/reset | `start-listener` | no |
| `filtered` | Filtered/unreachable | `switch-transport` | no |
| `timeout` | Timed out | `verify-listener` | no |
| `tls-error` | TLS/certificate failure | `fix-tls` | no |
| `protocol-mismatch` | Listener answered, not a shell | `fix-payload` | no |
| `no-shell` | Connected, no usable shell | `adjust-payload` | no |
| `unstable` | Session died / target erratic | `reconnect-in-lab` | **yes** |
| `denied` | Operator denied approval | `stop` | **yes** |
| `scope-blocked` | Out of scope | `stop` | **yes** |
| `detected` | WAF/IPS/rate limit | `stop` | **yes** |
| `error` | Command/listener error | `fix-command` | no |
| `inconclusive` | Not enough evidence | `gather-observation` | no |

One variable changes per attempt; never spray retries.

## Stabilization

`shellStabilization` builds the Linux PTY sequence: check `tty`/`TERM` → `python3 pty.spawn` →
`script -qc /bin/bash /dev/null` → socat PTY → `export TERM` → `stty rows/cols` → raw-mode
workaround (`Ctrl-Z`, `stty raw -echo; fg`) → `reset`. Steps whose tool is marked unavailable
(`tools: { python3: false }`) are omitted. Windows returns a short PowerShell note: a raw TCP
session has no ConPTY, so do not claim full interactivity without evidence.

## Evidence

Minimum for a shell finding:

- exact listener/staging argv and exit code;
- payload generation argv, artifact path, byte length and SHA-256;
- a short redacted transcript showing `id`/`whoami` and the in-scope host;
- UTC start/end timestamps and the Safe-mode approval id;
- cleanup confirmation: port closed, artifacts removed, sessions closed.

Never store bulk customer/account/personal data, cleartext credentials or hashes, private keys,
full filesystem archives, or third-party data. Mask secrets with `[redacted]`; `buildShellPlan`,
`summarizeShellPlan` and `buildShellSubagentPrompt` redact objectives, notes and excerpts.

## Cleanup

Every plan sets `cleanup.required: true` with six steps:

1. **close-sessions** — exit every shell; confirm no session/job remains.
2. **stop-listener** — stop nc/socat/msfconsole/HTTP and confirm the port is closed.
3. **remove-artifacts** — delete payloads, stagers, certificates, staging directories, FIFOs.
4. **restore-target** — restore any changed service/config to the baseline.
5. **restore-terminal** — `reset`/`stty sane`, close background jobs.
6. **verify-no-persistence** — confirm no service, scheduled task, cron entry or startup item.

## Delegation

`buildShellSubagentPrompt` produces two ordered roles:

| Role | Read-only | Write scope | Depends on |
|---|---|---|---|
| `shell-operator` | no | `<artifactRoot>/attempts/` | — |
| `shell-verifier` | yes | `<artifactRoot>/verification/` | operator task |

Both prompts restate scope, the exploitation approval, the no-persistence/no-worm/
no-destructive/no-credential-theft rules, the lab-first custom-shellcode rule and the cleanup
contract. `maxParallel` is capped at 4 (default 2).

## Limits

`SHELL_CAPS` bounds target length, notes, evidence ids, payload bytes and prompt length. Inputs
outside the caps are rejected, not silently truncated. The module never reads or writes files,
never touches the network, and never executes a tool — determinism and scope enforcement are
properties of the code, not of the prompt.

## Testing

```bash
node --test test/shells.test.mjs
```

The suite covers plan determinism, reverse/bind choices, listener construction, staged/stageless
compatibility, invalid and out-of-scope targets, public/wildcard listener rules, forbidden
objectives, lab-first custom shellcode, redaction, classification, stabilization, summaries,
delegation and source purity.

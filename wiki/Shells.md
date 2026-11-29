# Shells and listeners

`lib/host/shells.js` is the deterministic planning companion to the exploitation loop. It turns an
authorized shell-workflow request into a bounded plan — direction, transport, listener, payload
patterns, stabilization, cleanup and evidence — and classifies the observations the engine later
collects. The module is **pure**: it never executes a command, opens a socket, reads the clock or
generates an id, and every payload entry is a placeholders-only pattern with no attacker
infrastructure and no working shellcode. The engine remains the only component that calls
`pentest_exec`. The methodology reference is
[docs/SHELLS.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/SHELLS.md).

## On this page

- Safe checklist
- Caps and gates
- Direction: bind vs reverse
- Transport matrix
- Listeners
- Payload patterns
- Reading an outcome
- Cleanup and evidence
- Delegation

## Safe checklist

Only run this workflow against a system you own or are explicitly authorized to test. The module
enforces the mechanical checks; the operator remains responsible for authorization.

- The engagement is active and the Rules of Engagement are accepted.
- The target is a single in-scope host; exclusions win and metadata endpoints are refused.
- The action is classed **exploitation**, so Safe mode needs an operator approval.
- The objective is an ephemeral shell — not persistence, a worm, a destructive payload or
  credential theft. Those are rejected before a plan exists.
- The listener host is an explicit lab address; public listeners need opt-in.
- Custom shellcode has a successful isolated lab run and an evidence id.

## Caps and gates

A plan requires an accepted RoE, an active engagement and the `exploitation` phase. `SHELL_CAPS`
bounds target length, notes, evidence ids, payload bytes (1–4096, recommended 512) and prompt
length; inputs outside a cap are rejected, not silently truncated. Wildcard bindings (`0.0.0.0`,
`::`, `*`) are always refused.

## Direction: bind vs reverse

| | Reverse | Bind |
|---|---|---|
| Who listens | Operator | Target payload |
| Target needs | Outbound egress to the listener | Inbound access to the bind port |
| Exposure | Operator listener | A listener on the target |
| Default | Yes | Only when egress is blocked/restricted |
| Extra guardrail | Explicit listener binding | Explicit target interface; close the port |

`direction: "auto"` derives the choice from `egress`/`inbound` hints (`open`, `restricted`,
`blocked`, `filtered`, `closed`, `unknown`): blocked egress with open ingress → bind; filtered or
closed ingress → reverse; blocked egress with closed ingress is rejected because there is no viable
direction. The rationale is stored in `plan.directionRationale`.

## Transport matrix

| Transport | Default port | Encrypted | Detection | Listener hint | Default stage |
|---|---:|---|---|---|---|
| `tcp` | 4444 | no | medium | `nc` | stageless |
| `tls` | 4443 | yes | medium | `socat` | stageless |
| `http` | 8080 | no | low | `http` | staged |
| `https` | 8443 | yes | low | `http` | staged |
| `dns` | 53 | no | low | `msfconsole` | staged |

Coherence is enforced rather than assumed: a staged payload with `nc` or `socat` is rejected, and a
listener left on `auto` is upgraded to `msfconsole` instead of failing silently. TLS needs `socat`
(nc is plaintext), HTTP(S) transport needs the `http` staging listener or the `msfconsole` handler,
and an `http` listener requires an HTTP(S) transport.

## Listeners

`selectListener` builds command **patterns**, not a running process; every command records its
`purpose`, `runOn` (`operator`/`target`) and a note.

| Type | Shape | Guardrail |
|---|---|---|
| `nc` | `nc -lvnp <port> -s <host>` + `ss -ltnp` verify | explicit `-s` binding |
| `socat` | `socat TCP-LISTEN:…,bind=<host>,reuseaddr,fork -` or `OPENSSL-LISTEN` | explicit `bind=`; short-lived lab certificate |
| `msfconsole` | `use exploit/multi/handler; set PAYLOAD …; set LHOST …` | stop with `jobs -K` |
| `http` | `python3 -m http.server <port> --bind <host>` + handler | serves only the generated lab stage |

Reverse listeners default to loopback. A public address requires an explicit `listenerHost` **and**
`allowPublicListener: true` from an operator actor; the plan then carries a high-severity warning.

## Payload patterns

`SHELL_PAYLOAD_TEMPLATES` holds 20 placeholders-only patterns: msfvenom (Linux/Windows TCP,
HTTP(S) staged, bind), `nc` (`-e` and mkfifo), socat (TCP, TLS, explicit bind), bash `/dev/tcp`,
python, perl, php, powershell (TCP and HTTP cradle) and an authorized DNS tunnel client.

Placeholders: `{{LHOST}}`, `{{LPORT}}`, `{{BIND_HOST}}`, `{{BIND_PORT}}`, `{{OUTFILE}}`,
`{{FIFO}}`, `{{STAGE}}`, `{{DNS_ZONE}}`, `{{CERT}}`, `{{KEY}}`, `{{ITERATIONS}}`.

The plan marks each template `applicable` for its direction/platform/transport/stage, lists the
`selected` ids and a `primary`, and includes only the families that fit. Substituting placeholders
is the operator's job, from the approved lab plan.

### Shellcoding

`SHELLCODE_CONSTRAINTS` records what an artifact must respect — syscall ABI per architecture
(x64/x86 Linux, x64 Windows, arm64), null/forbidden bytes, encoder caveats (“not an AV-evasion
promise”), payload size, ASLR, NX/DEP, PIE and stack canaries. The module never emits or assembles
shellcode. `shellcode: "custom"` is rejected unless the caller supplies
`lab: { verified: true, evidenceId }`, and the plan keeps `labFirstRequired: true`.

## Reading an outcome

`pentest_shell { action: "record" }` classifies a real observation:

| Outcome | Meaning | Next action | Stops? |
|---|---|---|---|
| `shell` | Session shows the in-scope identity | `stabilize` | no |
| `partial` | Session exists, identity unconfirmed | `run-identity-check` | no |
| `no-connection`, `timeout` | Nothing connected | `verify-listener` | no |
| `closed` | Refused/reset | `start-listener` | no |
| `filtered` | Filtered/unreachable | `switch-transport` | no |
| `tls-error` | TLS/certificate failure | `fix-tls` | no |
| `protocol-mismatch`, `no-shell` | Answered, not a shell | `fix-payload` / `adjust-payload` | no |
| `unstable` | Session died / target erratic | `reconnect-in-lab` | **yes** |
| `denied`, `scope-blocked`, `detected` | No authorization, out of scope or detected | `stop` | **yes** |

One variable changes per attempt; never spray retries. A denied approval is final.

## Cleanup and evidence

Every plan sets `cleanup.required: true` with six steps: close every session, stop the
listener/handler/staging server and confirm the port is closed, remove payloads/stagers/certificates/
FIFOs/staging directories, restore any changed service or config, restore the operator terminal, and
verify no service, scheduled task, cron entry or startup item remains.

Minimum evidence for a shell finding:

- exact listener/staging argv and exit code;
- payload generation argv, artifact path, byte length and **SHA-256**;
- a short redacted transcript showing `id`/`whoami` and the in-scope host;
- UTC start/end timestamps and the Safe-mode approval id;
- cleanup confirmation: port closed, artifacts removed, sessions closed.

Never store bulk customer/account data, cleartext credentials or hashes, private keys, full
filesystem archives or third-party data.

## Delegation

| Role | Read-only | Write scope | Depends on |
|---|---|---|---|
| `shell-operator` | no | `<artifactRoot>/attempts/` | — |
| `shell-verifier` | yes | `<artifactRoot>/verification/` | operator task |

Both prompts restate scope, the exploitation approval, the no-persistence/no-worm/no-destructive/
no-credential-theft rules, the lab-first custom-shellcode rule and the cleanup contract.
`maxParallel` is capped at 4 (default 2).

## Related

- [Agent tools](Agent-Tools) — the full tool list and gates
- [Exploitation loop](Exploitation) — the attempt that usually precedes a shell
- [Privilege escalation](Privilege-Escalation) — what comes after the foothold
- [Exploit campaigns](Exploit-Campaigns) — parallel lanes and the build plan
- [Scope and safety](Scope-and-Safety) — approvals, scope and audit
- [docs/SHELLS.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/SHELLS.md)

# Pull request

## What changed

<!-- One or two paragraphs. Link the issue this closes, if any. -->

## Why

<!-- The problem this solves and why the chosen approach is the smallest correct one. -->

## How tested

<!-- Paste the summary line from `node --test test/*.test.mjs`. Describe any manual checks. -->

```text
# tests __ pass, __ fail, __ skipped
```

## Checklist

- [ ] `node --test test/*.test.mjs` passes locally.
- [ ] If `src-client/` changed, I ran `node scripts/build-client.mjs` and committed `client.js`.
- [ ] Documentation updated where behaviour or configuration changed.
- [ ] No secrets, API keys, tokens, cookies or real client data are included in the diff or logs.
- [ ] The change keeps the existing scope, approval, audit and execution gates intact.

## Safety impact

<!--
Does this pull request touch scope enforcement, Safe-mode approvals, the audit trail,
evidence hashing, credential handling or command execution gates? If yes, explain the
threat model and the tests that cover it. If no, write "None".
-->

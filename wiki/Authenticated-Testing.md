# Authenticated testing

Most real applications live behind a login. Since 1.7.0 the workbench can carry a session without
ever putting the secret in the engagement state or the page: save an auth profile, replay the form
login once, and use the captured cookies for later web and API testing. API documents can be
imported into in-scope endpoints, and endpoints the document does not describe can be added by
hand.

Everything on this page is authorized testing. The operator still accepts the Rules of Engagement
and owns the scope; the agent cannot accept either. See [Scope and safety](Scope-and-Safety).

## The five tools

| Tool | Purpose | Gate |
|---|---|---|
| `pentest_auth_set` | Save/replace an auth profile; full copy in the Host credential seam, redacted copy in state | RoE accepted (a draft is enough) |
| `pentest_auth_login` | Replay the saved form login once, capture `Set-Cookie`, store the refreshed profile | RoE + active engagement + in-scope login URL |
| `pentest_auth_clear` | Remove the profile and its session cookies | Session only |
| `pentest_api_import` | Parse OpenAPI 3.x / Swagger 2 / Postman v2.1, preview, then add selected in-scope endpoints | RoE + active engagement; out-of-scope entries skipped |
| `pentest_api_endpoints` | Add manual `METHOD /path` or absolute-URL endpoints | RoE + active engagement; URLs must be in scope |

The same operations are in the **Web test / API test** drawer: an auth-profile editor with a
`saved`/`expired`/`none` badge and Clear, a manual endpoint builder, and an import preview.

## Auth profile kinds

| Kind | Fields | Notes |
|---|---|---|
| `none` | — | Explicitly no authentication. |
| `basic` | `username`, `password` | Sends an `Authorization: Basic` header on replay. |
| `bearer` | `token` | A leading `Bearer ` is stripped; a JWT `exp` becomes `expiresAt` and drives the `expired` badge. |
| `header` | `headerName`, `headerValue` | Any API-key header; the name is validated and control characters refused. |
| `cookie` | `cookies` | At least one cookie, up to 100; the latest cookie expiry becomes `expiresAt`. |
| `form` | `loginUrl`, `username`, `password`, optional `mfaField` | Replayed once by `pentest_auth_login`; supports custom field names, `POST`/`GET`, JSON or form encoding, extra headers and a success check. |

Aliases (`token`/`jwt`/`oauth` → `bearer`, `apikey`/`api-key` → `header`,
`session`/`cookie-session` → `cookie`, `form-login`/`login` → `form`) are accepted.

A form profile also takes:

- `fields` — the names of the username/password/MFA inputs (default `username`/`password`/`mfa`).
- `successCheck` — `status` (up to six codes), `urlIncludes`, `bodyIncludes`.
- `contentType` — `application/x-www-form-urlencoded` (default) or `application/json`.
- `extraHeaders` — up to 20 headers (8 192 characters each).
- `mfaField` / `mfaCode` — the field name and the one-time code for the login call.
- `label`, `notes`, `expiresAt`.

## Secrets and redaction

- The full profile is written through the Host credential seam under `AUTH_PROFILE_<id>`; the
  engagement state holds only `redactProfile` output.
- Redacted: `password`, `token`, `headerValue`, cookie values and `mfaCode` become `[redacted]`;
  credential-shaped query parameters in `loginUrl` are masked; `authorization`, `cookie`,
  `set-cookie`, `x-api-key`-shaped `extraHeaders` are masked.
- A secret may be a reference instead of a literal: `env:NAME`, `secret:path`, `vault:path`,
  `keychain:NAME`, `ref:name`, or `{ ref: "env:NAME" }`. References stay readable and are resolved
  only when the profile is used.
- A failed credential write fails the save (`secret-write-failed`); the panel's "Configured" badge
  is confirmed by the credential store, not assumed.

## The login replay

`pentest_auth_login` sends exactly one request:

1. The login URL must pass `targetInScope`.
2. The body is rebuilt from the stored profile (or the `username`/`password`/`mfaCode` overrides).
3. The request uses the profile's method, content type and extra headers, a 20-second timeout and
   manual redirects.
4. `Set-Cookie` is captured (up to 100 cookies, 4 096 bytes each).
5. Success means the configured check passes **and** at least one cookie was captured.

There is no brute force, no credential spray and no retry loop. Results:

- `login-rejected` — credentials or MFA were refused.
- `login-without-session` — the check passed but no cookie was captured (the app may use a token
  in a JSON body; use the browser and save a `cookie` profile instead).
- `login-request-failed` — network/TLS/timeout before a response.

The MFA code is used for that run only and is not written back. A multi-step SSO, CSRF-token or
captcha flow is not automated: use the [browser drawer](Web-and-API-Testing) and store the captured
session as a `cookie` profile.

## What uses the saved profile

Once a profile is saved, three tools apply it automatically:

| Tool | How it uses the profile |
|---|---|
| `pentest_api_request` | Merges the profile's Authorization/token/API-key header into the request, or the captured session cookies for a `form` profile. The profile's value wins over a same-named explicit header. |
| `pentest_api_discover` | Sends the profile's headers (Authorization/token/API-key, plus `extraHeaders`) on discovery requests. A `form` profile contributes only its extra headers — no captured cookies. |
| `pentest_web_assess` | Sends the profile's headers on the assessment. A `form` profile contributes only its extra headers — no captured cookies. |

`pentest_api_fuzz` and `pentest_nuclei` are not changed by a saved profile. The profile is used as
stored even when the badge says `expired`; refresh it with `pentest_auth_set` (or log in again) or
call `pentest_auth_clear` to return to anonymous requests. There is no per-call opt-out in the tool
schema.

## API import

`pentest_api_import` accepts OpenAPI 3.x, Swagger 2 and Postman v2.1, JSON or YAML, up to 4 MB.
Two phases:

1. **Preview** — with no `endpoints` argument the document is parsed locally and the tool returns
   its title, counts and every operation with `scope: in | out | unknown`, plus a skipped list.
2. **Commit** — pass the selected operations back in `endpoints`; only in-scope, valid entries are
   stored, duplicates are ignored.

Caps: 500 paths, 300 endpoints, 30 parameters per endpoint, 100 skipped entries, 25 warnings.
Embedded URL credentials are stripped and credential-shaped query values are redacted before
storage. Nothing is sent to the target in either phase.

In the API drawer: choose a file (JSON/YAML) or paste the document, press **Preview import**,
select the operations and press **Add selected**.

## Manual endpoints

`pentest_api_endpoints` validates on the Host:

- method must be `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD` or `OPTIONS`;
- a path must start with `/` and contain no spaces, `#` or backslash;
- an absolute URL must be http(s) and in scope;
- relative paths resolve against the supplied `baseUrl`, the recorded API base URL or the first
  scope target.

The response reports `added`, the normalized `endpoints` and a `rejected` list with the index,
method, target and reason. A batch with at least one valid entry still succeeds.

## Worked sequence

```text
pentest_auth_set { profile: {
  kind: "form", label: "staging admin",
  loginUrl: "https://app.example.test/login",
  username: "tester", password: "env:STAGING_PASSWORD",
  fields: { username: "email", password: "pass", mfa: "otp" },
  mfaField: "otp", successCheck: { status: [302], urlIncludes: "/dashboard" }
} }

pentest_auth_login { mfaCode: "123456" }

pentest_api_import { text: "<openapi.yaml>", baseUrl: "https://app.example.test" }
pentest_api_import { endpoints: [ …selected… ], source: "openapi" }

pentest_api_endpoints { endpoints: [
  { method: "GET", path: "/api/v1/admin/users" }
] }
```

After the login, later `pentest_api_request` calls can pass the header the profile defines, and the
browser can receive the captured cookie through your own operator flow. Confirm the session with a
known authenticated page before drawing conclusions from a 401/403.

## Related

- [Web and API testing](Web-and-API-Testing) — browser, discovery, fuzzing and the deep campaign.
- [Scope and safety](Scope-and-Safety) — the authorization model and secret redaction rules.
- [Agent tools](Agent-Tools) — every tool by area.
- [Troubleshooting](Troubleshooting) — auth and import failure modes.
- [Release notes 1.7.0](Release-Notes-1.7.0) — what shipped in this release.

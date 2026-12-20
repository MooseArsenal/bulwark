# Security Policy

Bulwark is a security product, and reports about its own security are welcome.

## Reporting a vulnerability

Please report privately through GitHub's private vulnerability reporting:

**<https://github.com/MooseArsenal/bulwark/security/advisories/new>**

(Repository → **Security** tab → **Report a vulnerability**.)

Do not open a public issue, discussion or pull request for a suspected
vulnerability. Include what you can of:

- the affected component (CLI / GitHub Action, API, dashboard, a scanner) and
  version or commit;
- what an attacker can do, and what they need to already have;
- steps to reproduce, or a proof of concept;
- any suggested fix.

You should get an acknowledgement within a few days. Please give us a
reasonable chance to ship a fix before disclosing publicly; we will credit you
in the advisory unless you ask us not to.

## Supported versions

Fixes are made on the latest release line (`v2.x`) and published as a new
release. `uses: MooseArsenal/bulwark@v2` and
`ghcr.io/moosearsenal/bulwark-cli:latest` always point at it.

## Scope

In scope: this repository — the scan engine and CLI, the GitHub Action, the
API, the dashboard, and the Docker and compose files.

Out of scope: findings Bulwark reports about a target you scanned (those belong
to that target's owner), the bundled third-party scanners themselves (Nmap,
Nikto, Nuclei: report upstream), and anything requiring access the reporter
already controls (a compromised host, a leaked `.env`).

Only test against installations you own. Bulwark must only be pointed at
systems you are authorised to scan.

## Security baseline

What the project holds itself to; a gap in any of these is a valid report.

| Area | Baseline |
| --- | --- |
| **Authentication** | One mode per deployment (`BULWARK_AUTH_MODE`). In `oidc` and `clerk` mode Bulwark stores no passwords: API requests carry a signed JWT verified against the one configured issuer; the token's own issuer claim never selects which keys are trusted, and OIDC auto-provisioning is off by default. In `local` mode passwords are stored only as bcrypt hashes and sessions are signed with `BULWARK_SECRET_KEY`; sign-in is refused while that key is missing, short or a placeholder. |
| **Local sessions** | The dashboard's session is an `HttpOnly`, `SameSite=Strict` cookie (`Secure` in production or over https); page script cannot read it. A cookie-authenticated request that changes anything must carry the `X-Bulwark-CSRF` header. A one-time or reset password can only be used to set a new one: every other API route answers `403` until it is changed. Changing a password ends every session issued before it. |
| **Authorisation and tenancy** | Every query is scoped to the caller's organisation; another organisation's ids answer `404`. Roles: `admin`, `analyst`, viewer. |
| **Scan targets** | Internal, loopback, link-local and cloud-metadata addresses are refused unless explicitly allowed, and the validated IP is pinned for the scan (no DNS-rebind window). |
| **Stored scan credentials** | Encrypted with `BULWARK_CREDENTIAL_ENCRYPTION_KEY`; without a key the API refuses them rather than storing cleartext. Never returned by the API. |
| **Network exposure** | `docker-compose.yml` publishes Postgres, Redis and Flower on `127.0.0.1` only, and the API and dashboard on `127.0.0.1` unless `BULWARK_BIND_ADDRESS` is set. Put TLS in front before exposing either. |
| **No default passwords** | Compose refuses to start until `POSTGRES_PASSWORD` and `REDIS_PASSWORD` are set. In production the API refuses to start with a placeholder or short `BULWARK_SECRET_KEY`, placeholder database or Redis passwords, or debug on. |
| **API response headers** | `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and HSTS in production. API docs are disabled in production. |
| **Rate limiting** | Per client address and route class (scan launch, sign-in, auth, AI, planning, writes, reads). The sign-in limit (8 a minute) is kept in process when Redis is unreachable; the other classes fail open. `X-Forwarded-For` is ignored unless `BULWARK_TRUSTED_PROXY_COUNT` is set. |
| **Untrusted input** | Scanner output is sanitised before storage. The ATT&CK bundle is fetched over https from one host, size-capped, without following redirects. Unhandled errors return a generic `500`. |
| **AI assist** | Off unless `BULWARK_AI_ENABLED` and `ANTHROPIC_API_KEY` are both set. Evidence is redacted before it is sent; output is advisory and cannot change a finding. |
| **Siege Tower planning** | Optional, stateless, analyst-only. Plans are text: no code path executes a step of a plan. |
| **Secrets** | `.env` is git-ignored; configuration logging names variables and never prints their values. |
| **GitHub Action** | Inputs reach scripts as environment variables, never by interpolation into script text; the gate fails closed. |

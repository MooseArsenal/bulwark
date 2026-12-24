# ⛨ Bulwark

**Fortify · Detect · Defend**

Dynamic application security testing (DAST) built to run as a CI/CD pipeline gate. Point it at a running app, get findings mapped to OWASP / MITRE ATT&CK / compliance frameworks, and fail the build when something dangerous ships — with native GitHub Security tab integration via SARIF.

[![CI](https://github.com/MooseArsenal/bulwark/actions/workflows/ci.yml/badge.svg)](https://github.com/MooseArsenal/bulwark/actions/workflows/ci.yml)
[![Benchmark](https://github.com/MooseArsenal/bulwark/actions/workflows/benchmark.yml/badge.svg)](https://github.com/MooseArsenal/bulwark/actions/workflows/benchmark.yml)
[![Release](https://img.shields.io/github/v/release/MooseArsenal/bulwark?sort=semver)](https://github.com/MooseArsenal/bulwark/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-blue)]()

![The Bulwark platform dashboard: security-posture overview with average risk score, risk-score trend, finding severity breakdown, recent scans and critical findings](docs/screenshots/dashboard.png)

![Bulwark scanning a running API from its OpenAPI spec, catching a broken-auth and BOLA flaw and failing the CI gate](docs/demo/demo.gif)

---

## 30-second start

Add a security gate to any GitHub workflow:

```yaml
- name: Bulwark DAST gate
  uses: MooseArsenal/bulwark@v2
  with:
    target: http://localhost:3000
    allow-private: true   # the app under test runs on the runner itself
    fail-on: high
```

Findings show up in your repo's **Security → Code scanning** tab. The build fails if anything `high` or above is found. No account, no database, no security team required.

Or run it anywhere with Docker:

```bash
docker run --rm --network host ghcr.io/moosearsenal/bulwark-cli:latest \
  scan http://localhost:3000 --fail-on high --sarif results.sarif
```

---

## Why it exists

Pipeline security tooling skews two ways: heavyweight SAST/SCA scanners, or DAST products that a security team owns and developers never touch. Bulwark is the missing middle — **dynamic scanning of a running app that a developer drops into a pipeline in three lines.** It's the kind of tool the enterprise platforms (Tenable, Qualys, Rapid7) are repeatedly dinged for *not* being: simple, fast, and free to start.

- **Pipeline-native** — one command, sensible exit codes, SARIF output
- **API-aware** — point it at an OpenAPI/Swagger spec (`--api-spec`) and it checks whether endpoints declared as secured actually enforce it (BOLA, broken auth, error handling)
- **Diff-aware** — gate on **new** findings only (`--baseline` + `--fail-on-new`), with reviewable, expiring suppressions in `.bulwark.yml`
- **Zero infrastructure** — no database, agents, or account for the core scan
- **Findings with context** — OWASP Top 10, MITRE ATT&CK, Cyber Kill Chain, and four compliance frameworks (PCI-DSS v4.0, ISO 27001:2022, NIST CSF 2.0, CIS Controls v8)
- **Real CVE intelligence** — CVSS (NVD), exploit probability (EPSS), active-exploitation flags (CISA KEV)
- **SSRF-safe by design** — refuses to scan internal, loopback, and cloud-metadata addresses

-> **Full CLI & Action docs: [README-cli.md](README-cli.md)**

---

## What's in this repo

Bulwark has two faces that share one scan engine:

### 1. The CLI / GitHub Action  *(free, open source - start here)*
A lean, standalone scanner for pipelines and local use. No external dependencies — the scan engine runs, classifies findings, and emits SARIF/JSON with nothing but the container. This is what the Action and `ghcr.io/moosearsenal/bulwark-cli` ship.

### 2. The Bulwark Platform  *(self-hostable full stack)*
The same engine wrapped in a multi-tenant web application: a FastAPI backend, Next.js dashboard, PostgreSQL, and Celery workers. It adds scan history, live progress, scheduled scans, trend dashboards, threat-intel feed syncing (MITRE ATT&CK + AlienVault OTX), PDF reporting, and team/RBAC features. Run it with `docker compose up`.

The CLI can optionally report results to a platform instance (`--report-to <token>`), but never requires one.

---

## The platform in pictures

A completed scan lands on a results page: risk score, severity breakdown, and every finding with its CVSS, CISA KEV flag, OWASP category, source scanner and remediation.

![A completed scan of acme.example.com: risk score 83, severity counts, and the full findings list with CVSS, CISA KEV, OWASP tags and remediation](docs/screenshots/scan-detail.png)

The same findings drive the analysis views — a filterable findings backlog, the Cyber Kill Chain phase mapping, the OWASP Top 10 classification, and control mappings across four compliance frameworks.

| | |
|---|---|
| ![Findings backlog with severity, status and CISA KEV filters](docs/screenshots/findings.png) | ![Cyber Kill Chain: findings mapped to the Lockheed Martin 7 phases with a per-phase chart](docs/screenshots/killchain.png) |
| ![OWASP Top 10 assessment with a category radar and findings-by-category chart](docs/screenshots/owasp.png) | ![Compliance: findings mapped to PCI-DSS, ISO 27001, NIST CSF and CIS controls](docs/screenshots/compliance.png) |

Launching a scan is a target and a profile — from a fast headers-only PR gate to a full deep scan.

![Launch new scan: a target field and scan-profile cards (full, port, SSL/TLS, headers, DNS, Nikto, Nuclei, exposure, OSINT)](docs/screenshots/new-scan.png)

> Screenshots show Bulwark in demo mode with illustrative sample findings.

---

## Architecture

```
+-------------------------------------------------------+
|              Shared scan engine                       |
|  Nmap . TLS . headers . DNS . Nikto . Nuclei .        |
|  exposure . Shodan                                    |
|  -> OWASP / ATT&CK / kill-chain / compliance mapping  |
|  -> NVD + EPSS + CISA KEV enrichment                  |
+---------------+-------------------+---------------------+
                |                   |
     standalone_engine.py    scan_orchestrator.py
        (no DB / no I/O)      (Postgres + Redis + Celery)
                |                   |
        +-------+------+     +------+-----------+
        |  CLI / Action |     |  Bulwark Platform |
        |  SARIF . JSON |     |  Dashboard . API  |
        +---------------+     +-------------------+
```

The split is deliberate: the engine is decoupled from storage so it runs in a 3-line CI step *or* behind a full web platform, with identical findings either way.

---

## Tech stack

**Engine & CLI:** Python 3.12, async scanners, SARIF 2.1.0 output
**Platform backend:** FastAPI, SQLAlchemy (async), PostgreSQL, Celery + Redis, Clerk auth
**Platform frontend:** Next.js 15, React 19, TailwindCSS

The dashboard uses the MooseArsenal suite theme: light by default, with a dark mode toggled from the button in the top bar and remembered in the browser (`localStorage` key `bulwark-theme`). Fonts are bundled with the app; it makes no request to a font CDN.

**Scanners:** Nmap, Nikto, Nuclei, plus native TLS/header/DNS/exposure modules
**Packaging:** Docker, GitHub Actions (multi-arch builds to GHCR)

---

## Scan profiles

| Profile | Scanners | Use |
|---------|----------|-----|
| `headers` | security headers, HSTS, CSP, cookies | fast PR gate (~10s) |
| `web` | headers + TLS + Nikto + Nuclei | default, balanced |
| `network` | port scan + TLS posture | infrastructure checks |
| `api` | headers + TLS + OpenAPI-driven endpoint checks | REST/JSON APIs |
| `full` | everything + DNS + exposure + API | scheduled deep scans |

---

## Benchmarks

Bulwark is benchmarked against OWASP ZAP (baseline) on a ground-truth target —
a deliberately-vulnerable API whose flaws are known in advance — so coverage is
scored as **detection rate**, not raw finding count. The comparison is produced
by a [reproducible CI workflow](.github/workflows/benchmark.yml), never typed by
hand. On the ground-truth API, Bulwark's spec-driven checks catch the
authorization flaws (BOLA, broken auth) that a black-box baseline structurally
cannot see. See [`benchmarks/`](benchmarks/) for the method, targets, and how to
reproduce.

---

## Running the full platform

```bash
cp .env.example .env     # set two passwords and a secret key (see below); no external accounts required
docker compose up --build
# dashboard -> http://localhost:3001
# API docs  -> http://localhost:8000/docs
```

There are no default passwords. Compose stops with a message until
`POSTGRES_PASSWORD` and `REDIS_PASSWORD` are set in `.env`; generate each with
`openssl rand -hex 24` and paste the same value into the matching
`BULWARK_DATABASE_URL` / `BULWARK_REDIS_URL` / `BULWARK_CELERY_*` URLs.

Also set `BULWARK_SECRET_KEY`, which signs sign-in sessions. It ships blank,
and sign-in is refused until it is at least 32 characters; `openssl rand -hex 32`
makes one.

On first start it creates an admin and prints a one-time password in the
backend logs:

```bash
docker compose logs backend | grep -A1 bootstrap.admin_created
```

Sign in at http://localhost:3001 with `admin@bulwark.local` and that password;
you'll be prompted to set your own. That's the whole setup — no Clerk account,
no third-party service.

A new install has no scans. **See a sample scan**, on the dashboard, shows a
made-up completed scan so you can read a result before running one. It is
labelled as a sample, is never stored, and does not appear in your scans,
findings, reports or counts.

**Ports.** API `8000`, dashboard `3001`. Compose publishes both, and Postgres,
Redis and Flower, on `127.0.0.1` only. To reach the API and dashboard from
another machine, put a TLS-terminating reverse proxy in front and set
`BULWARK_BIND_ADDRESS`; the datastores stay on loopback regardless.

### Configuration names

Every Bulwark-owned setting is `BULWARK_<NAME>` (`BULWARK_SECRET_KEY`,
`BULWARK_DATABASE_URL`, `BULWARK_REDIS_URL`, `BULWARK_SMTP_*`, `BULWARK_OIDC_*`,
...). The older unprefixed names (`SECRET_KEY`, `DATABASE_URL`, ...) are still
read as a fallback, so an existing `.env` keeps working; at start-up the API
logs one warning listing the names to rename (names only, never values). When
both spellings are set, the `BULWARK_` one wins.

Names defined by someone else keep their spelling: `ANTHROPIC_API_KEY`, Clerk's
`CLERK_*` and `NEXT_PUBLIC_*`, the Postgres image's `POSTGRES_*`, and ngrok's
`NGROK_*`. `REDIS_PASSWORD` is read only by compose.

### ATT&CK data

Technique names, tactics and kill-chain mapping come from MITRE's live
Enterprise ATT&CK STIX bundle
(`raw.githubusercontent.com/mitre-attack/attack-stix-data`), synced daily by the
worker: https only, that host only, no redirects, 60 s timeout, 120 MB cap.
Revoked and deprecated techniques are kept and flagged, with the ID that
replaced them, and `GET /api/threat-intel/status` reports the ATT&CK version in
use. A snapshot of the index ships in the repository and answers lookups until
the first sync or when the network is unavailable; `BULWARK_ATTACK_OFFLINE=1`
disables fetching altogether. Maintainers refresh the snapshot with
`python -m app.services.threat_intel.attack_index`.

---

## Authentication

Pick the mode that fits your deployment with `BULWARK_AUTH_MODE` (users are always
authenticated with signed JWTs verified against a **configured** issuer — a
token's own issuer claim never decides which keys to trust):

- **`local`** (default): built-in email/password. Zero external dependencies —
  a first-run admin is created automatically (see above). Best for getting
  started and for self-hosting.
- **`oidc`**: your own provider — Keycloak, Authentik, Authelia, or any
  OIDC-compliant IdP. Set `BULWARK_OIDC_ISSUER` (and `BULWARK_OIDC_CLIENT_ID`); with
  `BULWARK_OIDC_AUTO_PROVISION=true` a user is created on first valid login, the first
  into the default organisation becoming its admin. Best for teams with SSO.
- **`clerk`**: Clerk-hosted auth — set the `CLERK_*` keys. Best for a managed
  hosted deployment.

Keep `NEXT_PUBLIC_AUTH_MODE` in sync with `BULWARK_AUTH_MODE` so the sign-in UI matches.

In `local` mode the dashboard's session is an `HttpOnly`, `SameSite=Strict`
cookie set by the API, so the dashboard and the API must share a site (for
example `app.example.com` and `api.example.com`, or two ports on one host) and
the dashboard's origin must be listed in `BULWARK_ALLOWED_ORIGINS`. Scripts and
other API clients can send the `access_token` returned by `POST /api/auth/login`
as a bearer token instead. Until the one-time password is replaced the API
answers `403` to everything else, and changing a password signs out every
other session.

In `oidc` and `clerk` mode Bulwark stores no passwords: sign-in is delegated to
the provider, and self-registration is whatever that provider allows (OIDC
auto-provisioning is off by default). In `local` mode passwords are stored only
as bcrypt hashes, and there is no self-registration.

## Exports and Siege Tower

**JSON export.** `GET /api/reports/scan/{scan_id}/json` returns a completed
scan in the `bulwark-scan/1` format: a superset of what the CLI writes with
`--json`. It has a top-level `target`, `format` and `generated_at`, the
original `scan` object, a `summary`, and every finding in full (title,
severity, source, CVE/CWE, CVSS/EPSS/KEV, OWASP, kill-chain phase, ATT&CK
technique, description, evidence, remediation, references, compliance mappings,
the affected `url`, and tracking fields). Anything that reads a CLI result
reads a dashboard export the same way.

**SARIF.** Each result carries its own finding's title at the start of
`message.text`, a stable `partialFingerprints["bulwarkFindingHash/v1"]`
(source + CWE + title + location) and its own location where the scanner
reported one, so an importer cannot merge two different findings that share a
rule. The CWE is in the rule id and in the rule's tags as
`external/cwe/cwe-<n>`.

**Siege Tower planning (optional).** [Siege Tower](https://github.com/MooseArsenal/SiegeTower)
turns a Rules of Engagement into ranked, ATT&CK-mapped attack plans. Bulwark
can call its planning engine in-process:

| Endpoint | What it does |
|---|---|
| `GET /api/siege/reference` | The engine's vocabulary: objectives, box types, platforms, restrictions, tactics, capabilities, limits |
| `POST /api/siege/plans` | Plans for a Rules of Engagement (strict, size-bounded body; unknown values are rejected) |
| `POST /api/scans/{scan_id}/siege/plans` | The same, with that completed scan's findings summarised beside the plan and matched to plan steps by ATT&CK technique |

The engine is an optional dependency, pinned to a commit of the public
repository in `backend/requirements-siege.txt` (`pip install -r
requirements-siege.txt`, or build the backend image with `--build-arg
BULWARK_INSTALL_SIEGE=true`). For a local checkout, set
`BULWARK_SIEGETOWER_PATH` to the directory containing the `siege_tower`
package. Without the engine these endpoints return `503` and nothing else
changes.

These endpoints need the `analyst` role, are scoped to your organisation, and
are stateless: no plan or rules of engagement is stored, only an audit entry
saying who asked. The engine plans from the rules of engagement alone; it has
no input for findings, so a scan adds context next to a plan and does not
change its ranking. **Nothing is ever executed**: the engine has no network or
process access, and Bulwark has no code path that runs a step of a plan.

Importing the other way, Siege Tower reads a Bulwark JSON export or SARIF file
directly.

## AI assist (optional, off by default)

Bulwark can use Claude to help you read scan results. It is **advisory**: the
scanner's findings and severities are the source of truth, AI output is stored
separately as an annotation labelled `ai_generated`, and nothing it says can
delete, hide, re-status or re-score a finding.

| Feature | Endpoint | What it does |
|---|---|---|
| Finding triage | `POST /api/ai/scans/{scan_id}/triage` (`GET` to re-read) | Groups duplicate findings by root cause, flags likely false positives with a reason and a confidence, adds a plain-language impact note per group |
| Fix suggestions | `POST /api/ai/findings/{finding_id}/fix` (`GET` to re-read) | A concise remediation with a code/config example for the detected stack |
| Scan-diff narrative | `POST /api/ai/scans/{scan_id}/diff-narrative` | Prose about what is new, fixed and still open versus an earlier scan of the same asset. The diff itself is computed by Bulwark and returned alongside |
| Auth helper | `POST /api/ai/auth-helper` | From a description of your login flow, proposes a scan credential config to review. Stores nothing, starts no scan, and never sees or returns a secret |
| Status | `GET /api/ai/status` | Whether AI assist is enabled and how much of today's quota is left |

**Enabling.** Set both `ANTHROPIC_API_KEY` and `BULWARK_AI_ENABLED=true`
(see `.env.example`). With either missing, these endpoints return
`503 AI assist is not configured` and no request leaves the server.
**Disabling** is setting `BULWARK_AI_ENABLED=false`; stored annotations remain
readable and can be dropped by emptying the `ai_annotations` table.

**What is sent to Anthropic.** Only when you call one of the endpoints above,
and only for the scan or finding you name: finding titles, severities, scanner
names, CVE/CWE/OWASP ids, and size-capped excerpts of the description,
evidence and scanner remediation (cuts are marked `[truncated N bytes]`). For
the auth helper: your description and a skeleton of the pasted form (tag and
field names only — field values are discarded). Before anything is sent it is
redacted: `Cookie`, `Authorization` and other credential headers, cookie
values, bearer/JWT/API-key/cloud-token shapes, `password=`-style assignments,
private keys and long opaque strings are replaced with `[REDACTED]`.
**Never sent:** stored scan credentials (these features do not read them), raw
scanner output, finding notes and assignees, user or organisation identifiers,
or internal database ids.

**Safeguards.** Scan output is attacker-controlled — a scanned site can plant
text aimed at the model — so it is passed as delimited data, the model is given
no tools, and its answer must fit a strict schema whose finding references are
checked against the scan (unknown ones are dropped). Calls require the
`analyst` role, are scoped to your organisation, are limited to
`BULWARK_AI_DAILY_QUOTA` per organisation per day (default 50), and each one
writes an audit-log entry with the feature and token usage but no content.
Clients must render AI output as plain text, never as HTML or Markdown.

Redaction is pattern-based and cannot be guaranteed to catch every secret a
scanned application might echo. If your scan evidence may contain data you
would not send to a third party, leave AI assist off.

## Upgrading

Schema changes are managed by Alembic and applied automatically on startup.

Upgrading from v1.0.x needs no manual step: those installs predate Alembic, so
the first start detects the existing tables, stamps them at the baseline
revision, and applies anything newer. Migrations run behind a Postgres advisory
lock, so bringing up the API and workers together is safe.

To apply migrations manually instead:

```bash
docker compose exec backend alembic upgrade head
```

Take a database backup before upgrading, as with any schema change.

Upgrading from v2.1.1 or earlier:

- Setting names gained a `BULWARK_` prefix. Your existing `.env` keeps working;
  rename at your convenience (the start-up warning lists what to rename).
- Compose no longer falls back to the password `changeme`. If your `.env` does
  not set `POSTGRES_PASSWORD` and `REDIS_PASSWORD`, set them to the values your
  existing volumes were created with before `docker compose up`.
- Compose now publishes the API and dashboard on `127.0.0.1`. Set
  `BULWARK_BIND_ADDRESS` if you relied on reaching them from another machine.
- The default allowed origin is `http://localhost:3001`, the dashboard's port.
- The ATT&CK sync now reads `mitre-attack/attack-stix-data` and adds three
  columns to `mitre_techniques` (applied automatically).

## Contributing & security

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for setup,
the test workflow, and how to add a scanner. Found a vulnerability **in Bulwark
itself**? Please report it privately per [SECURITY.md](SECURITY.md), not via a
public issue.

## Responsible use

Only scan systems you own or are explicitly authorised to test. Unauthorised scanning may be illegal. Bulwark blocks internal/loopback/metadata addresses by default, but you are responsible for having permission to scan any target.

**On compliance:** control mappings show which framework controls a finding is *relevant to*. They aid remediation prioritisation and are **not** a compliance assessment, audit, or attestation.

---

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability and for the
platform's security baseline.

## License

MIT — see [LICENSE](LICENSE). Bundled open-source scanners (Nmap, Nikto, Nuclei) retain their own licenses.

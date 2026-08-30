"""
Bulwark settings.

Environment variable names
--------------------------
Every Bulwark-owned setting is read from ``BULWARK_<NAME>`` (for example
``BULWARK_SECRET_KEY``, ``BULWARK_DATABASE_URL``). The older unprefixed name
(``SECRET_KEY``, ``DATABASE_URL``, ...) is still read as a fallback, and one
warning per process lists the names (never the values) that should be renamed.

Names defined by a third party stay as that party spells them:
``ANTHROPIC_API_KEY`` (suite-wide rule) and Clerk's ``CLERK_*`` variables,
which the Clerk SDK in the frontend reads from the same .env file.
"""
import logging
import os
from functools import lru_cache

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from app import __version__

ENV_PREFIX = "BULWARK_"

# Settings whose unprefixed name is deprecated, filled in by _env() below.
RENAMED_ENV_NAMES: list[str] = []
# Read straight from the environment elsewhere (not a Settings field).
_EXTRA_RENAMED = ["TRUSTED_PROXY_COUNT"]

_log = logging.getLogger("bulwark.config")
_legacy_warning_done = False


def _env(name: str, default):
    """A setting read from BULWARK_<NAME>, falling back to the legacy <NAME>."""
    RENAMED_ENV_NAMES.append(name)
    return Field(
        default=default,
        validation_alias=AliasChoices(ENV_PREFIX + name, name),
    )


def _dotenv_names(path) -> set[str]:
    """Variable NAMES defined in a .env file. Values are never kept."""
    names: set[str] = set()
    if not path:
        return names
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key = line.split("=", 1)[0].strip()
                if key.lower().startswith("export "):
                    key = key[7:].strip()
                if key:
                    names.add(key.upper())
    except OSError:
        pass
    return names


def legacy_env_names_in_use(environ=None, env_file=".env") -> list[str]:
    """Deprecated unprefixed names that are set without their BULWARK_ twin."""
    environ = os.environ if environ is None else environ
    present = {k.upper() for k in environ} | _dotenv_names(env_file)
    return sorted(
        name for name in RENAMED_ENV_NAMES + _EXTRA_RENAMED
        if name in present and (ENV_PREFIX + name) not in present
    )


def warn_legacy_env_names(environ=None, env_file=".env") -> list[str]:
    """Log ONE deprecation warning per process. Names only, never values."""
    global _legacy_warning_done
    names = legacy_env_names_in_use(environ, env_file)
    if names and not _legacy_warning_done:
        _legacy_warning_done = True
        _log.warning(
            "Deprecated environment variable names in use; rename each to its "
            "BULWARK_ form (the old names still work for now): %s",
            ", ".join(f"{n} -> {ENV_PREFIX}{n}" for n in names),
        )
    return names


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        # Fields carry BULWARK_/legacy aliases; keep construction by field
        # name working (tests, and Settings(secret_key=...) in code).
        populate_by_name=True,
    )

    # ── App ─────────────────────────────────────────────────────
    app_name: str = "Bulwark"
    app_version: str = __version__
    environment: str = _env("ENVIRONMENT", "development")
    debug: bool = _env("DEBUG", False)
    secret_key: str = _env("SECRET_KEY", "change-me-in-production")
    # The dashboard's origin. docker-compose publishes the UI on 3001.
    allowed_origins: str = _env("ALLOWED_ORIGINS", "http://localhost:3001")

    # Demo mode replaces unavailable scanners with illustrative sample
    # findings so the platform can be shown without the full toolchain or any
    # API keys. It is OFF by default and must be switched on deliberately:
    # with it off, Bulwark only ever reports what it actually observed.
    demo_mode: bool = _env("DEMO_MODE", False)

    # ── Authentication mode ─────────────────────────────────────
    # How the platform authenticates dashboard/API users:
    #   local  — built-in email/password (self-contained; the default for a
    #            fresh self-hosted install, so `docker compose up` just works)
    #   oidc   — your own OIDC provider (Keycloak, Authentik, Authelia, ...)
    #   clerk  — Clerk-hosted auth (best for a managed/hosted deployment)
    #   auto   — infer: oidc if BULWARK_OIDC_ISSUER set, else clerk if Clerk keys set,
    #            else local. Keeps existing deployments working unchanged.
    auth_mode: str = _env("AUTH_MODE", "auto")

    # First-run local admin. On first startup in local mode with an empty user
    # table, an admin is created. If no password is set here, a strong random
    # one is generated and logged once; either way the first login must change
    # it. Never leave a real password in a committed .env.
    bootstrap_admin_email: str = _env("BOOTSTRAP_ADMIN_EMAIL", "admin@bulwark.local")
    bootstrap_admin_password: str = _env("BOOTSTRAP_ADMIN_PASSWORD", "")

    # Lifetime of a local-auth session token.
    local_session_ttl_hours: int = _env("LOCAL_SESSION_TTL_HOURS", 12)

    # ── Database ────────────────────────────────────────────────
    database_url: str = _env(
        "DATABASE_URL", "postgresql+asyncpg://bulwark:changeme@localhost:5432/bulwark"
    )

    # ── Redis ───────────────────────────────────────────────────
    redis_url: str = _env("REDIS_URL", "redis://localhost:6379/0")

    # ── Celery ──────────────────────────────────────────────────
    celery_broker_url: str = _env("CELERY_BROKER_URL", "redis://localhost:6379/1")
    celery_result_backend: str = _env("CELERY_RESULT_BACKEND", "redis://localhost:6379/2")

    # ── Clerk ───────────────────────────────────────────────────
    clerk_secret_key: str = ""
    clerk_publishable_key: str = ""
    clerk_webhook_secret: str = ""
    # Explicit trusted Clerk issuer (https://<subdomain>.clerk.accounts.dev).
    # Normally derived from the publishable key; set only to override.
    clerk_issuer: str = ""

    # ── Generic OIDC (self-hosted auth) ─────────────────────────
    # An alternative to Clerk for self-hosters running their own IdP
    # (Keycloak, Authentik, Authelia, ...). Set the issuer to enable it.
    oidc_issuer: str = _env("OIDC_ISSUER", "")              # e.g. https://id.example.com/realms/main
    oidc_client_id: str = _env("OIDC_CLIENT_ID", "")           # expected `aud` on incoming tokens
    # Create a user on first valid login rather than requiring pre-provisioning.
    oidc_auto_provision: bool = _env("OIDC_AUTO_PROVISION", False)
    # Org that auto-provisioned users join, by slug. Created if absent.
    oidc_default_org_slug: str = _env("OIDC_DEFAULT_ORG_SLUG", "default")
    oidc_default_org_name: str = _env("OIDC_DEFAULT_ORG_NAME", "Default Organisation")
    oidc_default_role: str = _env("OIDC_DEFAULT_ROLE", "analyst")

    # ── Stripe ──────────────────────────────────────────────────
    stripe_secret_key: str = _env("STRIPE_SECRET_KEY", "")
    stripe_publishable_key: str = _env("STRIPE_PUBLISHABLE_KEY", "")
    stripe_webhook_secret: str = _env("STRIPE_WEBHOOK_SECRET", "")
    stripe_starter_price_id: str = _env("STRIPE_STARTER_PRICE_ID", "")
    stripe_pro_price_id: str = _env("STRIPE_PRO_PRICE_ID", "")
    stripe_enterprise_price_id: str = _env("STRIPE_ENTERPRISE_PRICE_ID", "")

    # ── External APIs ───────────────────────────────────────────
    shodan_api_key: str = _env("SHODAN_API_KEY", "")
    virustotal_api_key: str = _env("VIRUSTOTAL_API_KEY", "")
    hibp_api_key: str = _env("HIBP_API_KEY", "")
    alienvault_api_key: str = _env("ALIENVAULT_API_KEY", "")
    nvd_api_key: str = _env("NVD_API_KEY", "")

    # ── Alerts ──────────────────────────────────────────────────
    slack_webhook_url: str = _env("SLACK_WEBHOOK_URL", "")
    smtp_host: str = _env("SMTP_HOST", "smtp.gmail.com")
    smtp_port: int = _env("SMTP_PORT", 587)
    smtp_user: str = _env("SMTP_USER", "")
    smtp_password: str = _env("SMTP_PASSWORD", "")
    smtp_from: str = _env("SMTP_FROM", "noreply@bulwark.dev")

    # ── Scan credentials ────────────────────────────────────────
    # Fernet key (urlsafe base64, 32 bytes) encrypting stored scan
    # credentials. Unset means authenticated scanning is disabled — the API
    # refuses to accept credentials rather than storing them in cleartext.
    #   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
    credential_encryption_key: str = _env("CREDENTIAL_ENCRYPTION_KEY", "")

    # ── Scanning ────────────────────────────────────────────────
    # How many scanner stages may run against a target at once. Stages are
    # independent, so raising this shortens a FULL scan — but every active
    # scanner points at the same host, so this is also how hard Bulwark hits
    # someone's server. 4 reaches the practical floor (the slowest single
    # scanner) without turning a scan into a load test.
    scan_stage_concurrency: int = _env("SCAN_STAGE_CONCURRENCY", 4)

    # ── AI assist (optional, OFF by default) ────────────────────
    # LLM-backed advisory features: finding triage, fix suggestions, scan-diff
    # narrative, auth-config helper. Nothing is sent to Anthropic unless BOTH
    # an API key is set AND BULWARK_AI_ENABLED is true. AI output is advice
    # stored alongside findings; it never alters a scanner result.
    anthropic_api_key: str = ""
    bulwark_ai_enabled: bool = False
    bulwark_llm_model: str = "claude-opus-5-5"
    # AI calls each organisation may make per UTC day (all features combined).
    bulwark_ai_daily_quota: int = 50
    # Hard ceiling on one request to the API, in seconds.
    bulwark_ai_timeout_seconds: float = 90.0
    # Bounds on what is sent: findings per request, evidence bytes per finding.
    bulwark_ai_max_findings: int = 60
    bulwark_ai_max_evidence_bytes: int = 1500

    # ── Scan limits per plan ────────────────────────────────────
    starter_scan_limit: int = _env("STARTER_SCAN_LIMIT", 25)
    pro_scan_limit: int = _env("PRO_SCAN_LIMIT", 250)
    enterprise_scan_limit: int = _env("ENTERPRISE_SCAN_LIMIT", 99999)

    @property
    def origins_list(self) -> list[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]

    @property
    def clerk_issuer_url(self) -> str | None:
        """The one trusted Clerk issuer, or None if Clerk is not configured.

        Prefer the explicit override; otherwise derive it from the publishable
        key, which encodes the frontend-API host as base64. Deriving it means
        existing deployments gain issuer pinning with no new required config —
        and pinning is what closes the forge-any-issuer bypass.
        """
        if self.clerk_issuer:
            return self.clerk_issuer.rstrip("/")

        key = self.clerk_publishable_key.strip()
        for prefix in ("pk_test_", "pk_live_"):
            if key.startswith(prefix):
                import base64
                encoded = key[len(prefix):]
                try:
                    # Tolerate missing base64 padding.
                    decoded = base64.b64decode(encoded + "=" * (-len(encoded) % 4))
                    host = decoded.decode("utf-8").rstrip("$").rstrip("/")
                    if host:
                        return f"https://{host}"
                except Exception:
                    return None
        return None

    @property
    def ai_assist_available(self) -> bool:
        """True only when AI assist is both enabled and has a key to use."""
        return bool(self.bulwark_ai_enabled and self.anthropic_api_key.strip())

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer)

    @property
    def effective_auth_mode(self) -> str:
        """Resolve 'auto' to a concrete mode; otherwise return the explicit one.

        Inference preserves the behaviour of existing deployments: a config
        that set OIDC or Clerk keys keeps using them. A brand-new install with
        neither falls through to local, so it works out of the box.
        """
        mode = (self.auth_mode or "auto").lower()
        if mode != "auto":
            return mode
        if self.oidc_issuer:
            return "oidc"
        if self.clerk_secret_key or self.clerk_publishable_key:
            return "clerk"
        return "local"

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    def assert_production_safe(self) -> None:
        """Refuse to run in production with insecure placeholder values."""
        if not self.is_production:
            return
        problems = []
        if self.debug:
            problems.append("BULWARK_DEBUG must be false in production")
        if "change" in self.secret_key.lower() or len(self.secret_key) < 32:
            problems.append("BULWARK_SECRET_KEY must be a strong unique value (>=32 chars)")
        # Only require a provider's secret when that provider is the active
        # auth mode: a local-auth or OIDC deployment needs neither Clerk nor
        # Stripe, while a Clerk (hosted) deployment still needs both.
        mode = self.effective_auth_mode
        if mode == "clerk":
            for name, val in [
                ("CLERK_SECRET_KEY", self.clerk_secret_key),
                ("BULWARK_STRIPE_SECRET_KEY", self.stripe_secret_key),
            ]:
                if not val or "changeme" in val.lower():
                    problems.append(f"{name} is not configured")
        if mode not in ("local", "oidc", "clerk"):
            problems.append("BULWARK_AUTH_MODE must be local, oidc, clerk or auto")
        if mode == "local" and self.bootstrap_admin_password and (
            "changeme" in self.bootstrap_admin_password.lower()
            or len(self.bootstrap_admin_password) < 12
        ):
            problems.append(
                "BULWARK_BOOTSTRAP_ADMIN_PASSWORD is weak (>=12 chars, not a placeholder)")
        for label, url in [("Database", self.database_url), ("Redis", self.redis_url)]:
            if "changeme" in url.lower() or "replace_with" in url.lower():
                problems.append(f"{label} password is still a placeholder")
        if problems:
            raise RuntimeError(
                "Refusing to start in production with insecure config:\n  - "
                + "\n  - ".join(problems)
            )


@lru_cache
def get_settings() -> Settings:
    warn_legacy_env_names()
    return Settings()

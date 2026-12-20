"""
Local (built-in) authentication.

The default auth mode for a self-hosted Bulwark: an email/password login that
needs no external identity provider, so `docker compose up` ends at a working
sign-in rather than a wall. OIDC (SSO) and Clerk remain available for teams and
hosted deployments; see config.auth_mode.

Two primitives live here, both standard:

  * Password hashing with bcrypt (used directly rather than through passlib,
    whose 1.7.4 release misdetects bcrypt 5.x and can silently break — not a
    risk worth taking in an auth path).
  * A signed session token: a short-lived HS256 JWT keyed on BULWARK_SECRET_KEY, with a
    fixed `iss` of "bulwark-local" so the auth dependency can route it to this
    verifier and never confuse it with a Clerk/OIDC token.

Nothing here talks to the database; callers own user lookup and persistence.
"""
import hashlib
from datetime import datetime, timedelta, timezone

import bcrypt
from jose import JWTError, jwt

from app.config import get_settings

settings = get_settings()

# Fixed issuer so get_current_user can route a local token to local
# verification. It is never derived from the token itself.
LOCAL_ISSUER = "bulwark-local"

# The dashboard's session lives in this cookie: HttpOnly, so page script (and
# anything injected into the page) cannot read the token, and SameSite=Strict,
# so another site cannot make the browser send it.
SESSION_COOKIE = "bulwark_session"
# A request authenticated by the cookie must also carry this header on any
# state-changing method. A page on another origin cannot add a custom header
# without a CORS preflight, which only the configured origins pass.
CSRF_HEADER = "x-bulwark-csrf"

# While an account must change its password, its session may only do this.
PASSWORD_CHANGE_PATHS = frozenset({
    "/api/auth/me", "/api/auth/change-password", "/api/auth/logout", "/api/auth/config",
})


def password_version(password_hash: str | None) -> str:
    """A short fingerprint of the stored hash, carried in each session token.

    Changing the password changes the hash, so every token issued before the
    change stops verifying, without a table of revoked tokens. It reveals
    nothing useful about the hash: 64 bits of a SHA-256 over a bcrypt string.
    """
    return hashlib.sha256((password_hash or "").encode("utf-8")).hexdigest()[:16]
_ALGORITHM = "HS256"

# bcrypt hashes at most 72 bytes of input; longer passwords are truncated by
# the algorithm anyway, so we truncate explicitly to avoid a ValueError on
# some bcrypt builds and to make the behaviour obvious.
_BCRYPT_MAX = 72


def hash_password(password: str) -> str:
    pw = password.encode("utf-8")[:_BCRYPT_MAX]
    return bcrypt.hashpw(pw, bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    if not password_hash:
        return False
    try:
        return bcrypt.checkpw(
            password.encode("utf-8")[:_BCRYPT_MAX],
            password_hash.encode("utf-8"),
        )
    except (ValueError, TypeError):
        # Malformed stored hash — treat as a failed login, never an error.
        return False


class LocalAuthUnavailable(RuntimeError):
    """Local sign-in cannot work safely with the current configuration."""


def signing_key() -> str:
    """The key session tokens are signed with.

    An empty, short or placeholder BULWARK_SECRET_KEY would let anyone mint an
    admin token, so in that case no token is issued and none is accepted, in
    every environment (production start-up already refuses such a key).
    """
    key = settings.secret_key or ""
    if len(key) < 32 or "change" in key.lower():
        raise LocalAuthUnavailable(
            "Local sign-in is disabled until BULWARK_SECRET_KEY is set to a unique "
            "value of at least 32 characters (generate one with: openssl rand -hex 32)."
        )
    return key


def create_local_token(user_id: str, role: str, email: str,
                       ttl_hours: int | None = None, *, password_hash: str | None = None) -> str:
    """Issue a signed session token for a local user."""
    now = datetime.now(timezone.utc)
    ttl = ttl_hours if ttl_hours is not None else settings.local_session_ttl_hours
    claims = {
        "iss": LOCAL_ISSUER,
        "sub": user_id,
        "email": email,
        "role": role,
        "pwv": password_version(password_hash),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=ttl)).timestamp()),
    }
    return jwt.encode(claims, signing_key(), algorithm=_ALGORITHM)


def verify_local_token(token: str) -> dict:
    """Verify a local session token. Raises jose.JWTError on any problem."""
    try:
        key = signing_key()
    except LocalAuthUnavailable as exc:
        raise JWTError(str(exc)) from None
    return jwt.decode(
        token,
        key,
        algorithms=[_ALGORITHM],
        issuer=LOCAL_ISSUER,
        options={"verify_aud": False},
    )


# Basic password policy. Deliberately modest — the point is to stop "admin"
# and "password", not to frustrate a self-hoster. Tune via config later if
# there's demand.
MIN_PASSWORD_LENGTH = 10


def password_problems(password: str) -> list[str]:
    problems = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"must be at least {MIN_PASSWORD_LENGTH} characters")
    if password.lower() in {"password", "changeme", "admin", "bulwark"}:
        problems.append("is too common")
    return problems

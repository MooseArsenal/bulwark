"""
Redaction and size-capping for anything that leaves the server.

Two independent layers, because either alone is leaky:

  * a header allow-list — a header value is forwarded only when its name is
    known to be non-secret; everything else is replaced wholesale, so a
    credential header nobody thought to list is still withheld;
  * secret-shaped regexes over free text — evidence and descriptions quote
    raw requests and responses, where secrets appear outside any structure.

Over-redaction is the accepted failure mode: a triage note that lost a hash is
a minor loss, a session token sent to a third party is not.
"""
import re

REDACTED = "[REDACTED]"

# Response/request headers whose values describe configuration, not identity.
HEADER_ALLOWLIST = frozenset({
    "server", "x-powered-by", "via", "date", "content-type", "content-length",
    "content-encoding", "content-language", "cache-control", "pragma",
    "expires", "etag", "last-modified", "vary", "allow", "accept-ranges",
    "strict-transport-security", "content-security-policy",
    "content-security-policy-report-only", "x-frame-options",
    "x-content-type-options", "x-xss-protection", "referrer-policy",
    "permissions-policy", "feature-policy", "cross-origin-opener-policy",
    "cross-origin-embedder-policy", "cross-origin-resource-policy",
    "access-control-allow-origin", "access-control-allow-credentials",
    "access-control-allow-methods", "access-control-allow-headers",
    "access-control-expose-headers", "access-control-max-age",
    "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache",
    "x-permitted-cross-domain-policies", "expect-ct", "nel", "report-to",
    "www-authenticate", "location", "user-agent", "accept", "host",
})

# Headers that carry credentials. Matched in free text as `Name: value` lines.
_SECRET_HEADER_NAMES = (
    r"authorization|proxy-authorization|cookie|x-api-key|api-key|apikey|"
    r"x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|x-amz-security-token|"
    r"x-session-id|x-session-token|x-goog-api-key|x-upstream-auth|"
    r"x-forwarded-access-token"
)
_SECRET_HEADER_LINE = re.compile(
    rf"(?im)^([ \t>*<|-]*(?:{_SECRET_HEADER_NAMES})[ \t]*:[ \t]*)[^\r\n]+"
)
# Set-Cookie keeps the cookie name and its attributes (HttpOnly, Secure,
# SameSite are exactly what cookie findings are about) and drops the value.
_SET_COOKIE = re.compile(
    r"(?i)(set-cookie2?[ \t]*:[ \t]*[^=;\r\n]{1,128}=)[^;\r\n]*"
)

_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{1,15}://)[^/\s:@]+:[^/\s@]+@")
_AUTH_SCHEME = re.compile(
    r"(?i)\b(bearer|basic|digest|token|negotiate)([ \t]+)[A-Za-z0-9._~+/=\-]{8,}"
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*")

# Well-known token formats, recognisable by prefix alone.
_KNOWN_TOKENS = re.compile(
    r"\b(?:"
    r"(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}"          # AWS key ids
    r"|gh[pousr]_[A-Za-z0-9]{20,}"                            # GitHub
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_\-]{16,}"                             # GitLab
    r"|sk-[A-Za-z0-9_\-]{16,}"                                # Anthropic / OpenAI style
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{10,}"                  # Stripe
    r"|whsec_[A-Za-z0-9]{10,}"
    r"|xox[abeprs]-[A-Za-z0-9\-]{10,}"                        # Slack
    r"|AIza[0-9A-Za-z_\-]{35}"                                # Google API
    r"|ya29\.[0-9A-Za-z_\-]{20,}"                             # Google OAuth
    r"|npm_[A-Za-z0-9]{30,}"
    r"|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"          # SendGrid
    r")"
)

# key=value / key: value / "key": "value" where the key names a secret.
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)((?:^|[^A-Za-z0-9])"
    r"(?:[A-Za-z0-9_\-]{0,24}?"
    r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_\-]?key|access[_\-]?key|"
    r"private[_\-]?key|client[_\-]?secret|auth(?:orization)?|credential|"
    r"session(?:[_\-]?id)?|sessid|jsessionid|phpsessid|sid|csrf|xsrf|signature|sig)"
    r"[A-Za-z0-9_\-]{0,12})"
    r"[\"']?[ \t]*[:=][ \t]*[\"']?)"
    r"([^\s\"'&;,<>]{4,})"
)

# Unlabelled high-entropy blobs: long hex (hashes, session ids) and long
# base64url runs. Slashes are excluded so ordinary URL paths survive.
_LONG_HEX = re.compile(r"\b[A-Fa-f0-9]{32,}\b")
_LONG_B64 = re.compile(r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-+]{40,}={0,2}")

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def redact_text(text: str | None) -> str:
    """Return `text` with credential-shaped content replaced by a marker."""
    if not text:
        return ""
    if not isinstance(text, str):
        text = str(text)
    text = _CONTROL_CHARS.sub("", text)
    text = _PRIVATE_KEY.sub(REDACTED, text)
    text = _SECRET_HEADER_LINE.sub(lambda m: m.group(1) + REDACTED, text)
    text = _SET_COOKIE.sub(lambda m: m.group(1) + REDACTED, text)
    text = _URL_USERINFO.sub(lambda m: m.group(1) + REDACTED + "@", text)
    text = _AUTH_SCHEME.sub(lambda m: m.group(1) + m.group(2) + REDACTED, text)
    text = _JWT.sub(REDACTED, text)
    text = _KNOWN_TOKENS.sub(REDACTED, text)
    text = _SECRET_ASSIGNMENT.sub(_redact_assignment, text)
    text = _LONG_HEX.sub(REDACTED, text)
    text = _LONG_B64.sub(REDACTED, text)
    return text


def _redact_assignment(match: re.Match) -> str:
    # Leave an already-redacted value alone so markers do not nest.
    if match.group(2).startswith(REDACTED):
        return match.group(0)
    return match.group(1) + REDACTED


def redact_headers(headers: dict | None) -> dict[str, str]:
    """Allow-list a header mapping.

    A header not on the allow-list keeps its name (that it was present is
    useful, and not secret) and loses its value. Allow-listed values still
    pass through redact_text — a Location header can carry a token in its
    query string.
    """
    out: dict[str, str] = {}
    for name, value in (headers or {}).items():
        key = str(name).strip()
        if key.lower() in HEADER_ALLOWLIST:
            out[key] = redact_text(str(value))
        else:
            out[key] = REDACTED
    return out


def cap_text(text: str | None, max_bytes: int) -> str:
    """Cap `text` at `max_bytes` of UTF-8, saying so when anything is cut.

    Truncation is never silent: the marker states how many bytes were dropped,
    so neither the model nor a reader mistakes a clipped excerpt for the whole.
    """
    if not text:
        return ""
    raw = text.encode("utf-8")
    if max_bytes < 0:
        max_bytes = 0
    if len(raw) <= max_bytes:
        return text
    kept = raw[:max_bytes].decode("utf-8", errors="ignore")
    dropped = len(raw) - len(kept.encode("utf-8"))
    return f"{kept}\n[truncated {dropped} bytes]"


def prepare_untrusted(text: str | None, max_bytes: int) -> str:
    """Redact, then cap. Order matters: capping first could leave the head of
    a secret on the page with its recognisable shape cut off."""
    return cap_text(redact_text(text), max_bytes)

"""Nothing credential-shaped may leave the server; truncation is never silent."""
import pytest

from app.services.ai.redaction import (
    REDACTED, cap_text, prepare_untrusted, redact_headers, redact_text,
)

# Token-shaped fixtures are assembled at runtime so that this file contains no
# literal that a secret scanner would (rightly) flag. None of them is real.
JWT = ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "dBjftJeZ4CVPmB92K27uhbUJU1p1r"])
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
ANTHROPIC_KEY = "sk-" + "ant-api03-abcdefghijklmnop"
STRIPE_KEY = "sk_" + "live_" + "abcdefghijklmnop"
SLACK_TOKEN = "xoxb-" + "123456789012-abcdefghij"
GOOGLE_KEY = "AIza" + "SyA1234567890abcdefghijklmnopqrstuvw"


@pytest.mark.parametrize("secret, text", [
    ("s3cr3t-session-value", "Cookie: session=s3cr3t-session-value; theme=dark"),
    ("QWxhZGRpbjpvcGVuIHNlc2FtZQ==", "Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
    ("abc.def.ghi-token-123", "authorization: Bearer abc.def.ghi-token-123"),
    ("abc.def.ghi-token-123", "> Proxy-Authorization: Bearer abc.def.ghi-token-123"),
    ("k-9f8e7d6c5b4a", "X-API-Key: k-9f8e7d6c5b4a"),
    ("tok_live_998877", "X-Auth-Token: tok_live_998877"),
    ("abc.def.ghi-token-123", "the request used Bearer abc.def.ghi-token-123 inline"),
    (JWT, f"token in body: {JWT}"),
    (AWS_KEY, f"aws_access_key_id {AWS_KEY} leaked"),
    (GITHUB_TOKEN, f"found {GITHUB_TOKEN}"),
    (ANTHROPIC_KEY, f"key {ANTHROPIC_KEY}"),
    (STRIPE_KEY, f"stripe {STRIPE_KEY}"),
    (SLACK_TOKEN, f"slack {SLACK_TOKEN}"),
    (GOOGLE_KEY, f"google {GOOGLE_KEY}"),
    ("hunter2hunter2", "password=hunter2hunter2&user=bob"),
    ("hunter2hunter2", '{"password": "hunter2hunter2"}'),
    ("hunter2hunter2", "DB_PASSWORD: hunter2hunter2"),
    ("zzTOPsecret99", "api_key=zzTOPsecret99"),
    ("zzTOPsecret99", "https://example.com/cb?access_token=zzTOPsecret99&x=1"),
    ("abc123def456", "PHPSESSID=abc123def456"),
    ("p4ssw0rd", "https://admin:p4ssw0rd@db.internal/x"),
    ("5f4dcc3b5aa765d61d8327deb882cf99", "session id 5f4dcc3b5aa765d61d8327deb882cf99 seen"),
    ("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
     "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"),
    ("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
     "-----BEGIN RSA PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC (cut off"),
])
def test_secret_shapes_are_removed(secret, text):
    out = redact_text(text)
    assert secret not in out
    assert REDACTED in out


def test_set_cookie_keeps_name_and_flags_but_not_value():
    out = redact_text("Set-Cookie: sessionid=abc123XYZsecret; Path=/; HttpOnly; SameSite=Lax")
    assert "abc123XYZsecret" not in out
    # The cookie's name and attributes are what a cookie finding is about.
    assert "sessionid=" in out and "HttpOnly" in out and "SameSite=Lax" in out


def test_ordinary_scanner_text_survives():
    text = (
        "Missing security header: Content-Security-Policy\n"
        "Server: nginx/1.18.0\nOpen port 3306: MySQL 5.7.33\n"
        "GET /admin/login.php HTTP/1.1 returned 200"
    )
    assert redact_text(text) == text


def test_control_characters_are_dropped():
    assert redact_text("a\x00b\x1bc") == "abc"


def test_none_and_non_strings():
    assert redact_text(None) == ""
    assert redact_text(12345) == "12345"


def test_header_allow_list():
    out = redact_headers({
        "Server": "nginx/1.18.0",
        "Content-Security-Policy": "default-src 'self'",
        "Authorization": "Bearer abc.def.ghi-token-123",
        "Cookie": "session=s3cr3t",
        "Set-Cookie": "session=s3cr3t; HttpOnly",
        "X-Api-Key": "k-123456",
        "X-Internal-Trace-Token": "whatever-it-is",   # unknown => withheld
        "Location": "https://example.com/cb?access_token=zzTOPsecret99",
    })
    assert out["Server"] == "nginx/1.18.0"
    assert out["Content-Security-Policy"] == "default-src 'self'"
    for name in ("Authorization", "Cookie", "Set-Cookie", "X-Api-Key", "X-Internal-Trace-Token"):
        assert out[name] == REDACTED, name
    # Allow-listed values are still scrubbed.
    assert "zzTOPsecret99" not in out["Location"]
    assert "s3cr3t" not in str(out) and "abc.def" not in str(out)


def test_header_allow_list_is_case_insensitive_and_handles_none():
    assert redact_headers({"SERVER": "x", "AUTHORIZATION": "y"}) == {
        "SERVER": "x", "AUTHORIZATION": REDACTED,
    }
    assert redact_headers(None) == {}


def test_cap_states_exactly_how_much_was_cut():
    text = "A" * 5000
    out = cap_text(text, 1500)
    assert out.startswith("A" * 1500)
    assert out.endswith("[truncated 3500 bytes]")
    assert len(out) < 1600


def test_cap_leaves_short_text_untouched():
    assert cap_text("short", 1500) == "short"
    assert cap_text("", 10) == ""
    assert cap_text(None, 10) == ""


def test_cap_counts_bytes_and_never_splits_a_character():
    text = "é" * 100          # 200 bytes
    out = cap_text(text, 51)  # lands mid-character
    kept, marker = out.split("\n")
    assert kept == "é" * 25   # 50 bytes; the half character is dropped
    assert marker == "[truncated 150 bytes]"
    out.encode("utf-8")       # still valid text


def test_redaction_happens_before_capping():
    # A secret straddling the cap must not survive as a recognisable prefix.
    text = "x" * 90 + " password=hunter2hunter2hunter2"
    out = prepare_untrusted(text, 110)
    assert "hunter2" not in out

"""What the token layer must refuse, checked with real signatures.

The forgery these tests exist for is "algorithm confusion": an identity
provider's PUBLIC key is, by design, known to everyone. If a verifier can be
talked into treating that public key as an HMAC secret, anyone can sign a
token with it. Nothing here mocks the crypto.
"""
import base64
import hashlib
import hmac
import json
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core import tokens
from app.core.tokens import JWTError

ISSUER = "https://id.example.test"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _number(value: int) -> str:
    return _b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


@pytest.fixture(scope="module")
def provider():
    """An identity provider: its private key, public key forms, and JWKS entry."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = key.public_key()
    numbers = public.public_numbers()
    return {
        "private_pem": key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode(),
        "public_pem": public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
        "public_der": public.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),
        "jwk": {"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
                "n": _number(numbers.n), "e": _number(numbers.e)},
    }


def _claims(**extra):
    now = int(time.time())
    return {"iss": ISSUER, "sub": "alice", "iat": now, "exp": now + 300, **extra}


def _hs256(claims: dict, secret: bytes) -> str:
    """Sign an HS256 token by hand, with any bytes at all as the secret.

    A JWT library refuses to do this with a public key, which is the point of
    the guard, so the forgery is assembled directly.
    """
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "k1"}).encode())
    body = _b64(json.dumps(claims).encode())
    signature = hmac.new(secret, f"{header}.{body}".encode(), hashlib.sha256).digest()
    return f"{header}.{body}.{_b64(signature)}"


def test_a_token_signed_by_the_provider_verifies(provider):
    token = tokens.encode(_claims(), provider["private_pem"], algorithm="RS256",
                          headers={"kid": "k1"})
    assert tokens.verify_with_jwk(token, provider["jwk"], issuer=ISSUER)["sub"] == "alice"


@pytest.mark.parametrize("form", ["public_pem", "public_der"])
def test_a_token_hmac_signed_with_the_public_key_is_refused(provider, form):
    forged = _hs256(_claims(sub="attacker", role="admin"), provider[form])
    with pytest.raises(JWTError):
        tokens.verify_with_jwk(forged, provider["jwk"], issuer=ISSUER)


@pytest.mark.parametrize("jwk_change", [
    {"alg": "HS256"},                                   # key document names HMAC
    {"kty": "oct", "k": _b64(b"s" * 40), "alg": "HS256"},  # a symmetric key
    {"kty": "oct", "k": _b64(b"s" * 40)},               # symmetric, no alg given
    {"alg": "none"},
])
def test_a_key_document_offering_a_symmetric_key_is_refused(provider, jwk_change):
    jwk = {**provider["jwk"], **jwk_change}
    forged = _hs256(_claims(sub="attacker"), b"s" * 40)
    with pytest.raises(JWTError):
        tokens.verify_with_jwk(forged, jwk, issuer=ISSUER)


def test_an_unsigned_token_is_refused(provider):
    header = _b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    body = _b64(json.dumps(_claims(sub="attacker")).encode())
    with pytest.raises(JWTError):
        tokens.verify_with_jwk(f"{header}.{body}.", provider["jwk"], issuer=ISSUER)
    with pytest.raises(JWTError):
        tokens.verify_with_secret(f"{header}.{body}.", "k" * 40,
                                  algorithm="HS256", issuer=ISSUER)


@pytest.mark.parametrize("missing", ["exp", "iss"])
def test_a_token_without_an_expiry_or_issuer_is_refused(provider, missing):
    claims = _claims()
    del claims[missing]
    signed = tokens.encode(claims, provider["private_pem"], algorithm="RS256")
    with pytest.raises(JWTError):
        tokens.verify_with_jwk(signed, provider["jwk"], issuer=ISSUER)
    own = tokens.encode(claims, "k" * 40, algorithm="HS256")
    with pytest.raises(JWTError):
        tokens.verify_with_secret(own, "k" * 40, algorithm="HS256", issuer=ISSUER)


def test_another_issuers_token_is_refused(provider):
    token = tokens.encode(_claims(iss="https://elsewhere.example"),
                          provider["private_pem"], algorithm="RS256")
    with pytest.raises(JWTError):
        tokens.verify_with_jwk(token, provider["jwk"], issuer=ISSUER)


def test_the_audience_is_enforced_only_when_one_is_configured(provider):
    token = tokens.encode(_claims(aud="other-app"), provider["private_pem"], algorithm="RS256")
    assert tokens.verify_with_jwk(token, provider["jwk"], issuer=ISSUER)["aud"] == "other-app"
    with pytest.raises(JWTError):
        tokens.verify_with_jwk(token, provider["jwk"], issuer=ISSUER, audience="bulwark")
    with pytest.raises(JWTError):                       # configured, but token has none
        bare = tokens.encode(_claims(), provider["private_pem"], algorithm="RS256")
        tokens.verify_with_jwk(bare, provider["jwk"], issuer=ISSUER, audience="bulwark")


def test_a_provider_clock_slightly_ahead_is_tolerated_but_expiry_still_bites(provider):
    now = int(time.time())
    ahead = tokens.encode(_claims(iat=now + 20, nbf=now + 20),
                          provider["private_pem"], algorithm="RS256")
    assert tokens.verify_with_jwk(ahead, provider["jwk"], issuer=ISSUER)["sub"] == "alice"
    stale = tokens.encode(_claims(iat=now - 900, exp=now - 600),
                          provider["private_pem"], algorithm="RS256")
    with pytest.raises(JWTError):
        tokens.verify_with_jwk(stale, provider["jwk"], issuer=ISSUER)


def test_a_local_token_gets_no_grace_after_expiry():
    now = int(time.time())
    token = tokens.encode({"iss": ISSUER, "sub": "u", "iat": now - 60, "exp": now - 5},
                          "k" * 40, algorithm="HS256")
    with pytest.raises(JWTError):
        tokens.verify_with_secret(token, "k" * 40, algorithm="HS256", issuer=ISSUER)


def test_malformed_tokens_raise_the_one_error_callers_catch():
    for junk in ("", "not-a-token", "a.b.c", "a.b"):
        with pytest.raises(JWTError):
            tokens.unverified_claims(junk)
        with pytest.raises(JWTError):
            tokens.unverified_header(junk)

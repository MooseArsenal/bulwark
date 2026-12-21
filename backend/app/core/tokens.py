"""JWT handling for every auth mode, on PyJWT.

One place owns the library calls so the three verifiers (Clerk, generic OIDC,
local sessions) cannot drift apart in how strictly they check a token.

Two rules are enforced here rather than left to each caller:

* A key published in a JWKS document is only ever used for an asymmetric
  signature. A document that offered a symmetric key, or named an HMAC
  algorithm, is refused outright, so a public key can never be replayed as an
  HMAC secret (the "algorithm confusion" forgery).
* Every verified token must carry an expiry and an issuer.
"""
import jwt
from jwt import PyJWTError as JWTError

__all__ = [
    "JWTError", "encode", "unverified_claims", "unverified_header",
    "verify_with_jwk", "verify_with_secret",
]

# Signature algorithms accepted from an identity provider's JWKS.
ASYMMETRIC_ALGORITHMS = frozenset({
    "RS256", "RS384", "RS512",
    "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512",
    "EdDSA",
})

# Tolerance for clock drift between this host and an external identity
# provider. Local session tokens are issued and checked by the same clock and
# get none.
CLOCK_SKEW_SECONDS = 60


def encode(claims: dict, key: str, *, algorithm: str, headers: dict | None = None) -> str:
    return jwt.encode(claims, key, algorithm=algorithm, headers=headers)


def unverified_header(token: str) -> dict:
    """The token's header, NOT verified. Only for picking a key by `kid`."""
    return jwt.get_unverified_header(token)


def unverified_claims(token: str) -> dict:
    """The token's claims, NOT verified. Only for routing by `iss`; nothing
    read from here may be trusted until the token has been verified."""
    return jwt.decode(token, options={"verify_signature": False})


def verify_with_jwk(token: str, jwk: dict, *, issuer: str, audience: str | None = None) -> dict:
    """Verify a token against one key from a trusted issuer's JWKS.

    The audience is checked only when one is given. Raises JWTError on any
    failure.
    """
    algorithm = jwk.get("alg", "RS256")
    if algorithm not in ASYMMETRIC_ALGORITHMS or jwk.get("kty") == "oct":
        raise JWTError("Signing key is not an asymmetric signature key")
    key = jwt.PyJWK(jwk, algorithm=algorithm)
    return jwt.decode(
        token,
        key.key,
        algorithms=[algorithm],
        issuer=issuer,
        audience=audience,
        leeway=CLOCK_SKEW_SECONDS,
        options={"verify_aud": audience is not None, "require": ["exp", "iss"]},
    )


def verify_with_secret(token: str, secret: str, *, algorithm: str, issuer: str) -> dict:
    """Verify a token this application signed itself. Raises JWTError."""
    return jwt.decode(
        token,
        secret,
        algorithms=[algorithm],
        issuer=issuer,
        options={"verify_aud": False, "require": ["exp", "iss"]},
    )

"""Independent OIDC relying-party checks used by tests.

This deliberately does not call identity_core.crypto.jws: it re-implements the minimum needed to verify
a compact JWS from a JWKS using `cryptography` directly, so a bug shared between the provider's signer
and its own verifier cannot make a test pass by accident.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def pkce_pair() -> tuple[str, str]:
    verifier = b64u(secrets.token_bytes(48))
    return verifier, b64u(hashlib.sha256(verifier.encode()).digest())


def verify_with_jwks(token: str, jwks: dict) -> tuple[dict, dict]:
    """Return (header, claims) after verifying the signature against the JWKS entry named by kid."""
    h64, p64, s64 = token.split(".")
    header = json.loads(unb64u(h64))
    jwk = next(k for k in jwks["keys"] if k.get("kid") == header["kid"])
    assert jwk["alg"] == header["alg"], "header alg must equal the published key alg"
    sig, signing_input = unb64u(s64), f"{h64}.{p64}".encode()
    if jwk["kty"] == "EC":
        pub = ec.EllipticCurvePublicNumbers(int.from_bytes(unb64u(jwk["x"]), "big"), int.from_bytes(unb64u(jwk["y"]), "big"),
                                            ec.SECP256R1()).public_key()
        pub.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), signing_input,
                   ec.ECDSA(hashes.SHA256()))
    elif jwk["kty"] == "OKP":
        ed25519.Ed25519PublicKey.from_public_bytes(unb64u(jwk["x"])).verify(sig, signing_input)
    else:
        raise AssertionError("unexpected kty")
    return header, json.loads(unb64u(p64))


def half_hash(value: str, alg: str) -> str:
    """OIDC Core 3.1.3.6: left half of the hash matching the signing algorithm (SHA-512 for Ed25519)."""
    digest = hashlib.sha512 if alg == "EdDSA" else hashlib.sha256
    d = digest(value.encode("ascii")).digest()
    return b64u(d[: len(d) // 2])


def check_id_token(token: str, jwks: dict, *, issuer: str, client_id: str, nonce: str | None, now: float, access_token: str | None = None) -> dict:
    """OIDC Core 3.1.3.7 checks as a relying party would perform them. Raises AssertionError on any failure."""
    try:
        header, claims = verify_with_jwks(token, jwks)
    except InvalidSignature as exc:  # pragma: no cover - surfaced as a test failure
        raise AssertionError("bad signature") from exc
    assert header["alg"] in ("ES256", "EdDSA", "RS256")
    assert claims["iss"] == issuer
    aud = claims["aud"]
    assert aud == client_id or (isinstance(aud, list) and client_id in aud)
    assert claims["exp"] > now >= claims["iat"] - 5
    if nonce is not None:
        assert claims.get("nonce") == nonce
    if access_token is not None:
        assert claims["at_hash"] == half_hash(access_token, header["alg"])
    return claims

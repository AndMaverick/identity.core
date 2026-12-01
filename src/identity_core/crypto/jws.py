"""JWS compact serialization (RFC 7515) and JWK handling (RFC 7517, 7638) over `cryptography`.

Algorithms: ES256 and EdDSA (Ed25519, RFC 8037) for signing and verification, RS256 for
verification only (federation). Symmetric algorithms and "none" are never accepted. The verifier
binds the header `alg` to the key it resolved; the header never selects the key type.
No cryptographic primitive is implemented here: signing, verification, key generation and
serialization are `cryptography` calls. This module is parsing, strictness and format glue.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from ..errors import TokenError
from ..util import b64u_decode, b64u_encode, loads_strict

SIGN_ALGS = ("ES256", "EdDSA")
VERIFY_ALGS = ("ES256", "EdDSA", "RS256")
MAX_TOKEN_BYTES = 16 * 1024
_FORBIDDEN_HEADERS = ("crit", "jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256", "b64", "zip")
PrivateKey = ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey
PublicKey = ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey | rsa.RSAPublicKey


# --------------------------------------------------------------------------- JWK ---------
def generate_private_key(alg: str) -> PrivateKey:
    if alg == "ES256":
        return ec.generate_private_key(ec.SECP256R1())
    if alg == "EdDSA":
        return ed25519.Ed25519PrivateKey.generate()
    raise ValueError(f"cannot generate keys for {alg}")


def alg_for_key(key: Any) -> str:
    pub = key.public_key() if hasattr(key, "public_key") else key
    if isinstance(pub, ec.EllipticCurvePublicKey) and isinstance(pub.curve, ec.SECP256R1):
        return "ES256"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "EdDSA"
    if isinstance(pub, rsa.RSAPublicKey):
        return "RS256"
    raise ValueError("unsupported key type")


def public_jwk(key: Any, *, kid: str | None = None, use: str = "sig") -> dict:
    pub = key.public_key() if hasattr(key, "public_key") else key
    if isinstance(pub, ec.EllipticCurvePublicKey):
        ec_n = pub.public_numbers()
        jwk = {"kty": "EC", "crv": "P-256", "x": b64u_encode(ec_n.x.to_bytes(32, "big")), "y": b64u_encode(ec_n.y.to_bytes(32, "big"))}
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64u_encode(raw)}
    elif isinstance(pub, rsa.RSAPublicKey):
        rsa_n = pub.public_numbers()
        jwk = {"kty": "RSA", "n": b64u_encode(_int_bytes(rsa_n.n)), "e": b64u_encode(_int_bytes(rsa_n.e))}
    else:
        raise ValueError("unsupported key type")
    if kid:
        jwk["kid"] = kid
    jwk["use"] = use
    jwk["alg"] = alg_for_key(pub)
    return jwk


def _int_bytes(i: int) -> bytes:
    return i.to_bytes((i.bit_length() + 7) // 8 or 1, "big")


def jwk_thumbprint(jwk: dict) -> str:
    """RFC 7638: SHA-256 over the canonical JSON of the required members in lexicographic order."""
    kty = jwk.get("kty")
    members = {"EC": ("crv", "kty", "x", "y"), "OKP": ("crv", "kty", "x"), "RSA": ("e", "kty", "n")}.get(kty) if isinstance(kty, str) else None
    if members is None:
        raise ValueError("unsupported kty")
    doc = {m: jwk[m] for m in members}
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    return b64u_encode(hashlib.sha256(raw).digest())


def public_key_from_jwk(jwk: dict) -> PublicKey:
    try:
        kty = jwk["kty"]
        if "d" in jwk or any(k in jwk for k in ("p", "q", "dp", "dq", "qi")):
            raise ValueError("private members present in public JWK")
        if kty == "EC":
            if jwk.get("crv") != "P-256":
                raise ValueError("unsupported curve")
            x, y = b64u_decode(jwk["x"]), b64u_decode(jwk["y"])
            if len(x) != 32 or len(y) != 32:
                raise ValueError("bad coordinate length")
            return ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
        if kty == "OKP":
            if jwk.get("crv") != "Ed25519":
                raise ValueError("unsupported curve")
            raw = b64u_decode(jwk["x"])
            if len(raw) != 32:
                raise ValueError("bad key length")
            return ed25519.Ed25519PublicKey.from_public_bytes(raw)
        if kty == "RSA":
            n = int.from_bytes(b64u_decode(jwk["n"]), "big")
            e = int.from_bytes(b64u_decode(jwk["e"]), "big")
            if n.bit_length() < 2048:
                raise ValueError("RSA modulus below 2048 bits")
            return rsa.RSAPublicNumbers(e, n).public_key()
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"invalid JWK: {exc}") from exc
    raise ValueError("unsupported kty")


def private_key_to_pem(key: PrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def private_key_from_pem(pem: bytes) -> PrivateKey:
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey):
        raise ValueError("unsupported private key type")
    return key


# --------------------------------------------------------------------------- JWS ---------
@dataclass(frozen=True)
class ParsedJWS:
    header: dict
    payload: bytes
    signing_input: bytes
    signature: bytes

    @property
    def alg(self) -> str:
        return self.header["alg"]

    @property
    def kid(self) -> str | None:
        return self.header.get("kid")


def sign(payload: bytes, *, alg: str, key: PrivateKey, kid: str | None = None, typ: str | None = None) -> str:
    if alg not in SIGN_ALGS:
        raise ValueError(f"signing with {alg} is not supported")
    if alg_for_key(key) != alg:
        raise ValueError("key does not match algorithm")
    header: dict[str, str] = {"alg": alg}
    if typ:
        header["typ"] = typ
    if kid:
        header["kid"] = kid
    h = b64u_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    signing_input = f"{h}.{b64u_encode(payload)}".encode("ascii")
    if alg == "ES256":
        r, s = decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))  # type: ignore[union-attr,call-arg]
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        sig = key.sign(signing_input)  # type: ignore[call-arg]
    return signing_input.decode("ascii") + "." + b64u_encode(sig)


def parse(token: str, *, allowed_algs: tuple[str, ...] = VERIFY_ALGS) -> ParsedJWS:
    """Structural parse only. Raises TokenError with a stable reason. Never trusts the header."""
    if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES:
        raise TokenError("malformed")
    parts = token.split(".")
    if len(parts) != 3 or not all(parts[:2]):
        raise TokenError("malformed")
    try:
        header = loads_strict(b64u_decode(parts[0]))
        payload = b64u_decode(parts[1])
        signature = b64u_decode(parts[2])
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise TokenError("malformed") from exc
    if not isinstance(header, dict):
        raise TokenError("malformed")
    alg = header.get("alg")
    if not isinstance(alg, str):
        raise TokenError("malformed")
    if alg not in allowed_algs:
        raise TokenError("alg_not_allowed")
    if any(h in header for h in _FORBIDDEN_HEADERS):
        raise TokenError("forbidden_header")
    kid = header.get("kid")
    if kid is not None and (not isinstance(kid, str) or not 0 < len(kid) <= 128):
        raise TokenError("malformed")
    typ = header.get("typ")
    if typ is not None and not isinstance(typ, str):
        raise TokenError("malformed")
    return ParsedJWS(header, payload, (parts[0] + "." + parts[1]).encode("ascii"), signature)


def verify(parsed: ParsedJWS, key: PublicKey, expected_alg: str) -> None:
    """Verify signature. `expected_alg` comes from the key record, never from the token."""
    if parsed.alg != expected_alg or alg_for_key(key) != expected_alg:
        raise TokenError("alg_mismatch")
    try:
        if expected_alg == "ES256":
            if len(parsed.signature) != 64:
                raise TokenError("bad_signature")
            r = int.from_bytes(parsed.signature[:32], "big")
            s = int.from_bytes(parsed.signature[32:], "big")
            key.verify(encode_dss_signature(r, s), parsed.signing_input, ec.ECDSA(hashes.SHA256()))  # type: ignore[union-attr,call-arg,arg-type]
        elif expected_alg == "EdDSA":
            if len(parsed.signature) != 64:
                raise TokenError("bad_signature")
            key.verify(parsed.signature, parsed.signing_input)  # type: ignore[call-arg]
        elif expected_alg == "RS256":
            key.verify(parsed.signature, parsed.signing_input, padding.PKCS1v15(), hashes.SHA256())  # type: ignore[union-attr,call-arg,arg-type]
        else:  # pragma: no cover
            raise TokenError("alg_not_allowed")
    except InvalidSignature as exc:
        raise TokenError("bad_signature") from exc


def decode_claims(parsed: ParsedJWS) -> dict:
    try:
        claims = loads_strict(parsed.payload)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise TokenError("malformed") from exc
    if not isinstance(claims, dict):
        raise TokenError("malformed")
    return claims


def _num(v: Any) -> float | None:
    if isinstance(v, bool) or not isinstance(v, int | float):
        return None
    if v != v or v in (float("inf"), float("-inf")):
        return None
    return float(v)


def validate_claims(
    claims: dict,
    *,
    now: float,
    issuer: str,
    audience: str,
    leeway: float = 30.0,
    require_sub: bool = True,
) -> None:
    """RFC 7519 section 4.1 registered claims. exp is mandatory; iss and aud must match exactly."""
    if claims.get("iss") != issuer:
        raise TokenError("bad_issuer")
    aud = claims.get("aud")
    if isinstance(aud, str):
        ok = aud == audience
    elif isinstance(aud, list) and all(isinstance(a, str) for a in aud):
        ok = audience in aud
    else:
        ok = False
    if not ok:
        raise TokenError("bad_audience")
    if require_sub and not (isinstance(claims.get("sub"), str) and claims["sub"]):
        raise TokenError("missing_sub")
    exp = _num(claims.get("exp"))
    if exp is None:
        raise TokenError("missing_exp")
    if now >= exp + leeway:
        raise TokenError("expired")
    if "nbf" in claims:
        nbf = _num(claims["nbf"])
        if nbf is None:
            raise TokenError("malformed")
        if now < nbf - leeway:
            raise TokenError("not_yet_valid")
    if "iat" in claims:
        iat = _num(claims["iat"])
        if iat is None:
            raise TokenError("malformed")
        if iat > now + leeway:
            raise TokenError("not_yet_valid")

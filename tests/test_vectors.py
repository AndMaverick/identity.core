"""Published test vectors: RFC 4226 appendix D, RFC 6238 appendix B, RFC 7515 A.3, RFC 8037 A.4, RFC 7638 3.1."""

from __future__ import annotations

import pytest

from identity_core.authn import totp
from identity_core.crypto import jws
from identity_core.errors import TokenError
from identity_core.util import b64u_decode, b64u_encode

# ---- RFC 4226 Appendix D: HOTP, secret "12345678901234567890", 6 digits
HOTP_VECTORS = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]


@pytest.mark.parametrize("counter,expected", list(enumerate(HOTP_VECTORS)))
def test_rfc4226_hotp(counter, expected):
    assert totp.hotp(b"12345678901234567890", counter) == expected


# ---- RFC 6238 Appendix B: 8 digits; seeds are ASCII digit strings repeated to the hash length
SEED = {"sha1": b"12345678901234567890", "sha256": b"12345678901234567890123456789012",
        "sha512": b"1234567890123456789012345678901234567890123456789012345678901234"}
RFC6238 = [
    (59, "sha1", "94287082"), (59, "sha256", "46119246"), (59, "sha512", "90693936"),
    (1111111109, "sha1", "07081804"), (1111111109, "sha256", "68084774"), (1111111109, "sha512", "25091201"),
    (1111111111, "sha1", "14050471"), (1111111111, "sha256", "67062674"), (1111111111, "sha512", "99943326"),
    (1234567890, "sha1", "89005924"), (1234567890, "sha256", "91819424"), (1234567890, "sha512", "93441116"),
    (2000000000, "sha1", "69279037"), (2000000000, "sha256", "90698825"), (2000000000, "sha512", "38618901"),
    (20000000000, "sha1", "65353130"), (20000000000, "sha256", "77737706"), (20000000000, "sha512", "47863826"),
]


@pytest.mark.parametrize("t,algo,expected", RFC6238)
def test_rfc6238_totp(t, algo, expected):
    assert totp.totp(SEED[algo], t, digits=8, algo=algo) == expected


# ---- RFC 7515 Appendix A.3: ES256 example
A3_JWK = {"kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
          "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0", "d": "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}
A3_TOKEN = ("eyJhbGciOiJFUzI1NiJ9."
            "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ."
            "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q")


def test_rfc7515_a3_es256_signature_verifies():
    pub = jws.public_key_from_jwk({k: v for k, v in A3_JWK.items() if k != "d"})
    parsed = jws.parse(A3_TOKEN)
    jws.verify(parsed, pub, "ES256")


def test_rfc7515_a3_tampered_payload_fails():
    h, p, s = A3_TOKEN.split(".")
    pub = jws.public_key_from_jwk({k: v for k, v in A3_JWK.items() if k != "d"})
    bad = jws.parse(f"{h}.{b64u_encode(b64u_decode(p) + b' ')}.{s}")
    with pytest.raises(TokenError) as e:
        jws.verify(bad, pub, "ES256")
    assert e.value.reason == "bad_signature"


# ---- RFC 8037 Appendix A.4: Ed25519 signing is deterministic, so we can reproduce the signature exactly
A4_D = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"
A4_X = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
A4_SIGNING_INPUT = b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc"
A4_SIG = "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"


def test_rfc8037_a4_ed25519_reproduces_signature_and_verifies():
    from cryptography.hazmat.primitives.asymmetric import ed25519

    priv = ed25519.Ed25519PrivateKey.from_private_bytes(b64u_decode(A4_D))
    assert jws.public_jwk(priv)["x"] == A4_X
    assert b64u_encode(priv.sign(A4_SIGNING_INPUT)) == A4_SIG
    pub = jws.public_key_from_jwk({"kty": "OKP", "crv": "Ed25519", "x": A4_X})
    jws.verify(jws.parse(A4_SIGNING_INPUT.decode() + "." + A4_SIG), pub, "EdDSA")


# ---- RFC 7638 section 3.1: thumbprint of the example RSA key
RFC7638_N = ("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W"
             "-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyr"
             "dkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw")


def test_rfc7638_rsa_thumbprint():
    jwk = {"kty": "RSA", "n": RFC7638_N, "e": "AQAB", "alg": "RS256", "kid": "2011-04-29"}
    assert jws.jwk_thumbprint(jwk) == "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    assert jws.public_key_from_jwk({k: v for k, v in jwk.items() if k in ("kty", "n", "e")})  # 2048-bit key loads

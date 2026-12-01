"""HOTP (RFC 4226) and TOTP (RFC 6238) on the standard library HMAC; recovery codes.

HMAC itself is the stdlib/OpenSSL implementation. This module is the truncation and windowing logic,
verified against the RFC 4226 appendix D and RFC 6238 appendix B test vectors in the test suite.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
from urllib.parse import quote

from ..util import consteq

_ALGOS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}  # noqa: S324 (RFC 6238 default)
# Crockford-like alphabet without ambiguous characters: 32 symbols, 5 bits each.
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789x"


def hotp(secret: bytes, counter: int, digits: int = 6, algo: str = "sha1") -> str:
    if not 6 <= digits <= 10:
        raise ValueError("digits out of range")
    if counter < 0:
        raise ValueError("negative counter")
    mac = hmac.new(secret, struct.pack(">Q", counter), _ALGOS[algo]).digest()
    offset = mac[-1] & 0x0F
    binary = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10**digits)).zfill(digits)


def totp(secret: bytes, at: float, *, step: int = 30, digits: int = 6, algo: str = "sha1", t0: int = 0) -> str:
    return hotp(secret, int((int(at) - t0) // step), digits, algo)


def verify_totp(
    secret: bytes, code: str, at: float, *, step: int = 30, digits: int = 6, algo: str = "sha1", window: int = 1,
    last_step: int = -1,
) -> int | None:
    """Return the matched time step, or None. Steps <= `last_step` are rejected (replay protection)."""
    if not isinstance(code, str) or len(code) != digits or not code.isascii() or not code.isdigit():
        return None
    current = int(at) // step
    matched: int | None = None
    for s in range(current - window, current + window + 1):  # always scan the full window
        if s < 0:
            continue
        if consteq(hotp(secret, s, digits, algo), code) and s > last_step and (matched is None or s > matched):
            matched = s
    return matched


def new_secret() -> bytes:
    return secrets.token_bytes(20)


def otpauth_uri(secret: bytes, account: str, issuer: str, *, digits: int = 6, period: int = 30) -> str:
    b32 = base64.b32encode(secret).decode().rstrip("=")
    label = quote(f"{issuer}:{account}", safe="")
    return f"otpauth://totp/{label}?secret={b32}&issuer={quote(issuer, safe='')}&algorithm=SHA1&digits={digits}&period={period}"


def new_recovery_code() -> str:
    raw = "".join(secrets.choice(_ALPHABET) for _ in range(16))  # 80 bits
    return "-".join(raw[i : i + 4] for i in range(0, 16, 4))


def normalise_recovery_code(code: str) -> str | None:
    c = code.strip().lower().replace("-", "").replace(" ", "")
    if len(c) != 16 or any(ch not in _ALPHABET for ch in c):
        return None
    return "-".join(c[i : i + 4] for i in range(0, 16, 4))

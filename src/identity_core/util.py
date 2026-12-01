"""Small shared helpers: ids, strict base64url, strict JSON, constant-time comparison."""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import re
import secrets
import unicodedata
from typing import Any

from .errors import ValidationError

_B64U_RE = re.compile(r"^[A-Za-z0-9_-]*$")
ID_PREFIXES = {
    "org": "org_",
    "user": "usr_",
    "service": "svc_",
    "group": "grp_",
    "session": "ses_",
    "role": "rol_",
}


def new_id(prefix: str) -> str:
    """Random, unguessable identifier: prefix + 120 bits in lowercase base32."""
    return prefix + base64.b32encode(secrets.token_bytes(15)).decode().lower().rstrip("=")


def random_secret(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def consteq(a: str | bytes, b: str | bytes) -> bool:
    """Constant-time equality. Every secret comparison in the code base goes through here."""
    if isinstance(a, str):
        a = a.encode()
    if isinstance(b, str):
        b = b.encode()
    return hmac.compare_digest(a, b)


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    """Strict base64url without padding. Rejects any character outside the alphabet."""
    if not isinstance(text, str) or not _B64U_RE.match(text) or len(text) % 4 == 1:
        raise ValueError("invalid base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64url") from exc


def _reject_dupes(pairs: list[tuple[str, Any]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _reject_const(name: str) -> Any:
    raise ValueError(f"non-finite number {name}")


def loads_strict(data: str | bytes, *, max_depth: int = 32) -> Any:
    """JSON parse that rejects duplicate keys, NaN/Infinity and absurd nesting."""
    if isinstance(data, bytes):
        data = data.decode("utf-8")
    obj = json.loads(data, object_pairs_hook=_reject_dupes, parse_constant=_reject_const)
    _check_depth(obj, max_depth)
    return obj


def _check_depth(obj: Any, limit: int) -> None:
    stack = [(obj, 1)]
    while stack:
        cur, d = stack.pop()
        if d > limit:
            raise ValueError("json nesting too deep")
        if isinstance(cur, dict):
            stack.extend((v, d + 1) for v in cur.values())
        elif isinstance(cur, list):
            stack.extend((v, d + 1) for v in cur)


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def norm_name(value: str) -> str:
    """Case-insensitive, Unicode-normalised comparison form for usernames and names."""
    return unicodedata.normalize("NFKC", value).strip().casefold()


_NAME_RE = re.compile(r"^[\w.@+\-]{1,128}$")


def check_name(value: object, what: str = "name") -> str:
    if not isinstance(value, str) or not _NAME_RE.match(value) or "\x00" in value:
        raise ValidationError(f"invalid {what}")
    return value


def check_str(value: object, what: str, *, max_len: int = 256, min_len: int = 1) -> str:
    if not isinstance(value, str) or not (min_len <= len(value) <= max_len) or "\x00" in value:
        raise ValidationError(f"invalid {what}")
    return value


def split_token(token: object) -> tuple[str, str]:
    """Split an opaque `<id>.<secret>` credential. Anything that is not such a string yields ('', '')."""
    if not isinstance(token, str) or len(token) > 512:
        return "", ""
    ident, _, secret = token.partition(".")
    return ident, secret

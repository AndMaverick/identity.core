"""Key material handling: purpose-separated subkeys, keyed hashing of opaque secrets, AEAD sealing.

All primitives come from the `cryptography` library (HKDF-SHA256, HMAC-SHA256, AES-256-GCM).
"""

from __future__ import annotations

import base64
import hashlib
import hmac as _hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import ValidationError

_SEAL_VERSION = b"\x01"


class KeyVault:
    def __init__(self, master_key: bytes):
        if len(master_key) != 32:
            raise ValidationError("master key must be exactly 32 bytes")
        self._master = bytes(master_key)
        self._cache: dict[str, bytes] = {}

    @classmethod
    def from_b64(cls, text: str) -> KeyVault:
        try:
            raw = base64.urlsafe_b64decode(text.strip() + "=" * (-len(text.strip()) % 4))
        except Exception as exc:
            raise ValidationError("master key is not valid base64") from exc
        return cls(raw)

    @classmethod
    def generate(cls) -> KeyVault:
        return cls(os.urandom(32))

    def export_b64(self) -> str:
        return base64.urlsafe_b64encode(self._master).decode().rstrip("=")

    def derive(self, purpose: str) -> bytes:
        key = self._cache.get(purpose)
        if key is None:
            key = HKDF(
                algorithm=hashes.SHA256(), length=32, salt=None, info=b"identity.core/" + purpose.encode()
            ).derive(self._master)
            self._cache[purpose] = key
        return key

    def mac(self, purpose: str, data: str | bytes) -> str:
        """Keyed hash (HMAC-SHA256, hex) used to store opaque high-entropy secrets and lookup keys."""
        if isinstance(data, str):
            data = data.encode()
        return _hmac.new(self.derive("mac/" + purpose), data, hashlib.sha256).hexdigest()

    def seal(self, purpose: str, plaintext: bytes, aad: bytes = b"") -> bytes:
        nonce = os.urandom(12)
        ct = AESGCM(self.derive("aead/" + purpose)).encrypt(nonce, plaintext, aad)
        return _SEAL_VERSION + nonce + ct

    def open(self, purpose: str, blob: bytes, aad: bytes = b"") -> bytes:
        if not blob or blob[:1] != _SEAL_VERSION or len(blob) < 1 + 12 + 16:
            raise ValidationError("sealed blob malformed")
        try:
            return AESGCM(self.derive("aead/" + purpose)).decrypt(blob[1:13], blob[13:], aad)
        except Exception as exc:
            raise ValidationError("sealed blob failed authentication") from exc

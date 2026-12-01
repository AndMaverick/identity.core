"""Password hashing (argon2id via argon2-cffi), policy checks, rehash-on-parameter-change.

Passwords are NFKC-normalised before hashing. Hashes use the PHC string format, so the parameters
used for each hash travel with it and `needs_rehash` can detect any drift from current settings.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from ..errors import ValidationError

# OWASP Password Storage Cheat Sheet lists argon2id with m>=19 MiB, t>=2, p=1 as the floor.
MIN_MEMORY_KIB = 19 * 1024
MIN_TIME_COST = 2

_COMMON = frozenset(
    """password password1 password123 passw0rd letmein welcome qwerty qwertyuiop abc123 iloveyou admin administrator
    changeme default monkey dragon football baseball master login princess sunshine trustno1 12345678 123456789
    1234567890 111111111111 000000000000 qwerty123456 password1234 passwordpassword adminadmin welcome123 letmein123
    correcthorsebatterystaple""".split()
)


@dataclass(frozen=True)
class PasswordParams:
    time_cost: int = 3
    memory_kib: int = 64 * 1024
    parallelism: int = 4
    hash_len: int = 32
    salt_len: int = 16


@dataclass(frozen=True)
class PasswordPolicy:
    min_length: int = 12
    max_length: int = 256


class PasswordService:
    def __init__(self, params: PasswordParams | None = None, policy: PasswordPolicy | None = None, *, allow_weak_params: bool = False):
        self.params = params or PasswordParams()
        self.policy = policy or PasswordPolicy()
        if not allow_weak_params and (self.params.memory_kib < MIN_MEMORY_KIB or self.params.time_cost < MIN_TIME_COST):
            raise ValidationError("password hashing parameters are below the supported minimum")
        self._hasher = PasswordHasher(
            time_cost=self.params.time_cost, memory_cost=self.params.memory_kib, parallelism=self.params.parallelism,
            hash_len=self.params.hash_len, salt_len=self.params.salt_len, type=Type.ID,
        )
        self._dummy = self._hasher.hash("dummy-password-for-timing-equalisation")

    @staticmethod
    def normalise(password: str) -> str:
        return unicodedata.normalize("NFKC", password)

    def check_policy(self, password: str, *, username: str | None = None) -> None:
        if not isinstance(password, str):
            raise ValidationError("password must be a string")
        pw = self.normalise(password)
        if len(pw) < self.policy.min_length:
            raise ValidationError(f"password must be at least {self.policy.min_length} characters", code="weak_password")
        if len(pw) > self.policy.max_length:
            raise ValidationError("password too long", code="weak_password")
        low = pw.casefold()
        if low in _COMMON or (username and (low == username.casefold() or username.casefold() in low and len(username) >= 4)):
            raise ValidationError("password is too easy to guess", code="weak_password")
        if len(set(pw)) < 5:
            raise ValidationError("password has too little variety", code="weak_password")

    def hash(self, password: str) -> str:
        return self._hasher.hash(self.normalise(password))

    def verify(self, stored: str | None, password: str) -> bool:
        """Constant-effort verification: unknown accounts burn the same hashing work."""
        pw = self.normalise(password) if isinstance(password, str) else ""
        if len(pw) > self.policy.max_length:
            pw = pw[: self.policy.max_length]
        target = stored or self._dummy
        try:
            ok = self._hasher.verify(target, pw)
        except VerifyMismatchError:
            return False
        except (VerificationError, InvalidHashError):
            return False
        return bool(ok) and stored is not None

    def needs_rehash(self, stored: str) -> bool:
        try:
            return self._hasher.check_needs_rehash(stored)
        except InvalidHashError:
            return True

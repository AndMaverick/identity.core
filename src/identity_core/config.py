"""Structured configuration with secure defaults. Environment variables use the IDENTITY_CORE_ prefix."""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from .errors import ValidationError


@dataclass
class Settings:
    # persistence
    db_path: str = "identity-core.db"
    synchronous: str = "FULL"
    # token issuance
    issuer: str = "http://127.0.0.1:8443"
    audience: str = "identity.core"
    signing_alg: str = "ES256"
    access_ttl: int = 600
    refresh_ttl: int = 14 * 86400
    clock_leeway: int = 5
    key_overlap: int | None = None  # default: access_ttl + clock_leeway + 60
    id_token_ttl: int = 300
    # sessions
    session_idle: int = 8 * 3600
    session_absolute: int = 7 * 86400
    # passwords
    password_time_cost: int = 3
    password_memory_kib: int = 64 * 1024
    password_parallelism: int = 4
    password_min_length: int = 12
    allow_weak_password_params: bool = False
    # throttling and lockout
    lockout_max_failures: int = 5
    lockout_base_seconds: int = 30
    lockout_max_seconds: int = 3600
    mfa_max_attempts: int = 5
    mfa_challenge_ttl: int = 300
    recovery_ttl: int = 1800
    invite_ttl: int = 7 * 86400
    auth_code_ttl: int = 60
    # federation (outbound calls to external identity providers)
    federation_state_ttl: int = 600
    federation_jwks_ttl: int = 300
    federation_http_timeout: float = 5.0
    federation_max_response_bytes: int = 256 * 1024
    federation_allow_private_networks: bool = False
    # approvals
    approval_ttl: int = 3 * 86400
    approvals_required: int = 1
    # server
    host: str = "127.0.0.1"
    port: int = 8443
    max_body_bytes: int = 256 * 1024
    request_timeout: float = 15.0
    rate_limit_per_minute: int = 600
    auth_rate_limit_per_minute: int = 30
    trust_forwarded_for: bool = False
    shutdown_grace_seconds: float = 10.0
    metrics_public: bool = False
    log_level: str = "info"
    # secrets (never logged; excluded from repr)
    master_key: str = field(default="", repr=False)
    operator_token: str = field(default="", repr=False)

    def effective_key_overlap(self) -> int:
        return self.key_overlap if self.key_overlap is not None else self.access_ttl + self.clock_leeway + 60

    def validate(self) -> Settings:
        if self.signing_alg not in ("ES256", "EdDSA"):
            raise ValidationError("signing_alg must be ES256 or EdDSA")
        if not re.match(r"^https?://", self.issuer):
            raise ValidationError("issuer must be an http(s) URL")
        if self.access_ttl <= 0 or self.access_ttl > 3600:
            raise ValidationError("access_ttl must be in 1..3600 seconds")
        if self.refresh_ttl < self.access_ttl:
            raise ValidationError("refresh_ttl must be at least access_ttl")
        if self.clock_leeway < 0 or self.clock_leeway > 120:
            raise ValidationError("clock_leeway must be in 0..120 seconds")
        if self.key_overlap is not None and self.key_overlap < self.access_ttl + self.clock_leeway:
            raise ValidationError("key_overlap must cover access_ttl + clock_leeway")
        if not 30 <= self.federation_state_ttl <= 3600:
            raise ValidationError("federation_state_ttl must be in 30..3600 seconds")
        if self.federation_http_timeout <= 0 or self.federation_http_timeout > 60:
            raise ValidationError("federation_http_timeout must be in (0, 60] seconds")
        if self.approvals_required < 1:
            raise ValidationError("approvals_required must be >= 1")
        if self.synchronous.upper() not in ("NORMAL", "FULL", "EXTRA"):
            raise ValidationError("synchronous must be NORMAL, FULL or EXTRA")
        return self

    def validate_for_serving(self) -> Settings:
        self.validate()
        if not self.master_key:
            raise ValidationError("IDENTITY_CORE_MASTER_KEY is required to serve (32 bytes, base64url)")
        if len(self.operator_token) < 32:
            raise ValidationError("IDENTITY_CORE_OPERATOR_TOKEN must be at least 32 characters")
        return self

    @classmethod
    def load(cls, path: str | Path | None = None, env: dict[str, str] | None = None) -> Settings:
        env = dict(os.environ if env is None else env)
        data: dict[str, Any] = {}
        if path:
            raw = Path(path).read_bytes()
            data = tomllib.loads(raw.decode()) if str(path).endswith(".toml") else json.loads(raw)
        known = {f.name: f for f in fields(cls)}
        for name, f in known.items():
            val = env.get("IDENTITY_CORE_" + name.upper())
            if val is not None:
                data[name] = val
        out: dict[str, Any] = {}
        for k, v in data.items():
            if k not in known:
                raise ValidationError(f"unknown setting {k!r}")
            t = str(known[k].type)
            if "bool" in t and isinstance(v, str):
                v = v.strip().lower() in ("1", "true", "yes", "on")
            elif "int" in t and "float" not in t and isinstance(v, str):
                v = int(v)
            elif "float" in t and isinstance(v, str):
                v = float(v)
            out[k] = v
        return cls(**out).validate()

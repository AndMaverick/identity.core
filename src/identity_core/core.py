"""Composition root: wires every service around one database, vault and clock."""

from __future__ import annotations

from pathlib import Path

from .admin.approvals import ApprovalService
from .admin.provisioning import ScimService
from .audit import AuditLog
from .authn.federation import FederationService, Transport
from .authn.login import AuthService
from .authn.mfa import MfaService
from .authn.oauth import OAuthService
from .authn.passwords import PasswordParams, PasswordPolicy, PasswordService
from .authn.recovery import Outbox, RecoveryService
from .authn.throttle import Throttle
from .authn.tokens import TokenService
from .authz.engine import Authorizer
from .authz.repo import AuthzRepo
from .changes import ChangeBus
from .clock import Clock, SystemClock
from .config import Settings
from .crypto.keyring import KeyRing
from .db import Database, open_database
from .events import SecurityEvents
from .identity.groups import GroupService
from .identity.orgs import OrgService
from .identity.principals import PrincipalService
from .identity.sessions import SessionService
from .metrics import Metrics
from .vault import KeyVault


class Core:
    def __init__(self, db: Database, vault: KeyVault, settings: Settings, clock: Clock | None = None, *, cache_size: int = 20_000, transport: Transport | None = None):
        self.db, self.vault, self.settings = db, vault, settings
        self.clock = clock or SystemClock()
        self.metrics = Metrics()
        self.ns_cache: dict = {}
        self.policy_cache: dict = {}
        self.changes = ChangeBus(db)
        self.audit = AuditLog(db, vault, self.clock)
        self.events = SecurityEvents(db, self.clock, self.metrics)
        self.passwords = PasswordService(
            PasswordParams(settings.password_time_cost, settings.password_memory_kib, settings.password_parallelism),
            PasswordPolicy(min_length=settings.password_min_length),
            allow_weak_params=settings.allow_weak_password_params,
        )
        self.throttle = Throttle(db, vault, self.clock, max_failures=settings.lockout_max_failures,
                                 base_lock=settings.lockout_base_seconds, max_lock=settings.lockout_max_seconds)
        self.keyring = KeyRing(db, vault, self.clock, default_alg=settings.signing_alg,
                               min_overlap_seconds=settings.access_ttl + settings.clock_leeway)
        self.orgs = OrgService(self)
        self.principals = PrincipalService(self)
        self.groups = GroupService(self)
        self.sessions = SessionService(self)
        self.outbox = Outbox(self)
        self.tokens = TokenService(self)
        self.mfa = MfaService(self)
        self.auth = AuthService(self)
        self.recovery = RecoveryService(self)
        self.oauth = OAuthService(self)
        self.federation = FederationService(self, transport)
        self.authz_repo = AuthzRepo(self)
        self.authorizer = Authorizer(self, cache_size=cache_size)
        self.approvals = ApprovalService(self)
        self.scim = ScimService(self)
        self.ready = False
        self.draining = False  # set by the server on shutdown: readiness fails and new requests are refused

    @classmethod
    def open(cls, settings: Settings, *, vault: KeyVault | None = None, clock: Clock | None = None, cache_size: int = 20_000,
             transport: Transport | None = None) -> Core:
        settings.validate()
        if vault is None:
            if not settings.master_key:
                raise ValueError("a master key is required")
            vault = KeyVault.from_b64(settings.master_key)
        if settings.db_path != ":memory:":
            Path(settings.db_path).parent.mkdir(parents=True, exist_ok=True)
        db = open_database(settings.db_path, synchronous=settings.synchronous)
        try:
            core = cls(db, vault, settings, clock, cache_size=cache_size, transport=transport)
            core.keyring.bootstrap()
        except BaseException:
            db.close()
            raise
        core.ready = True
        return core

    def close(self) -> None:
        self.ready = False
        self.db.close()

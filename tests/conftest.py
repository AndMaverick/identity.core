"""Shared fixtures. Password hashing uses minimal (test-only) argon2 parameters; production floors are enforced
in PasswordService unless `allow_weak_password_params` is set, and tests/test_passwords.py covers the floor."""

from __future__ import annotations

import pytest

from identity_core.authz.repo import ApprovalGrant
from identity_core.clock import FakeClock
from identity_core.config import Settings
from identity_core.core import Core
from identity_core.vault import KeyVault

STRONG = "correct-horse-battery-9X"


def make_settings(**kw) -> Settings:
    base = dict(
        db_path=":memory:", password_time_cost=1, password_memory_kib=8, password_parallelism=1,
        allow_weak_password_params=True, issuer="http://idp.test", audience="api.test", lockout_base_seconds=30,
    )
    base.update(kw)
    return Settings(**base).validate()


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def core(clock):
    c = Core.open(make_settings(), vault=KeyVault.generate(), clock=clock)
    yield c
    c.close()


@pytest.fixture
def granted():
    return ApprovalGrant("test-capability")


class World:
    """A small two-tenant world used by many tests."""

    def __init__(self, core: Core):
        self.core = core
        self.org_a = core.orgs.create("acme", "Acme")
        self.org_b = core.orgs.create("globex", "Globex")
        self.a = self.org_a["id"]
        self.b = self.org_b["id"]

    def user(self, org: str, name: str, password: str = STRONG, **kw) -> dict:
        return self.core.principals.create_user(org, name, password=password, **kw)


@pytest.fixture
def world(core):
    return World(core)

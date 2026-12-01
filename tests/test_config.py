"""Settings validation and loading: every rejected value, precedence, type coercion, secrets."""

from __future__ import annotations

import json

import pytest

from identity_core.config import Settings
from identity_core.errors import ValidationError


@pytest.mark.parametrize("change", [
    {"signing_alg": "HS256"}, {"signing_alg": "RS256"}, {"issuer": "ftp://x"}, {"issuer": "id.example"},
    {"access_ttl": 0}, {"access_ttl": 3601}, {"refresh_ttl": 100, "access_ttl": 600}, {"clock_leeway": -1}, {"clock_leeway": 121},
    {"key_overlap": 10, "access_ttl": 600}, {"federation_state_ttl": 29}, {"federation_state_ttl": 3601},
    {"federation_http_timeout": 0}, {"federation_http_timeout": 61}, {"approvals_required": 0}, {"synchronous": "OFF"},
])
def test_invalid_settings_are_rejected(change):
    with pytest.raises(ValidationError):
        Settings(**change).validate()


def test_defaults_are_valid_and_production_strength():
    s = Settings().validate()
    assert (s.password_time_cost, s.password_memory_kib, s.password_parallelism) == (3, 65536, 4)
    assert s.allow_weak_password_params is False and s.trust_forwarded_for is False and s.metrics_public is False
    assert s.effective_key_overlap() == s.access_ttl + s.clock_leeway + 60


def test_serving_requires_a_master_key_and_a_long_operator_token():
    with pytest.raises(ValidationError):
        Settings().validate_for_serving()
    with pytest.raises(ValidationError):
        Settings(master_key="k", operator_token="short").validate_for_serving()
    Settings(master_key="k", operator_token="x" * 32).validate_for_serving()


def test_secrets_are_not_in_repr():
    r = repr(Settings(master_key="SECRETKEY", operator_token="t" * 40))
    assert "SECRETKEY" not in r and "t" * 40 not in r


def test_load_precedence_and_coercion(tmp_path):
    f = tmp_path / "s.toml"
    f.write_text('port = 9000\naccess_ttl = 100\nmetrics_public = false\nfederation_http_timeout = 2.5\n')
    env = {"IDENTITY_CORE_PORT": "9100", "IDENTITY_CORE_METRICS_PUBLIC": "Yes", "IDENTITY_CORE_FEDERATION_HTTP_TIMEOUT": "3", "IDENTITY_CORE_ISSUER": "https://id.test"}
    s = Settings.load(f, env)
    assert s.port == 9100 and s.access_ttl == 100 and s.metrics_public is True and s.federation_http_timeout == 3.0 and s.issuer == "https://id.test"
    j = tmp_path / "s.json"
    j.write_text(json.dumps({"host": "0.0.0.0", "lockout_max_failures": 7}))  # noqa: S104
    assert Settings.load(j, {}).lockout_max_failures == 7


def test_unknown_keys_and_bad_numbers_are_errors(tmp_path):
    f = tmp_path / "s.json"
    f.write_text(json.dumps({"nonsense": 1}))
    with pytest.raises(ValidationError):
        Settings.load(f, {})
    with pytest.raises((ValidationError, ValueError)):
        Settings.load(None, {"IDENTITY_CORE_PORT": "abc"})
    with pytest.raises(ValidationError):
        Settings.load(None, {"IDENTITY_CORE_ACCESS_TTL": "0"})

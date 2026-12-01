"""OIDC relying party: flow integrity, id_token validation attacks, account resolution rules, and the HTTP transport."""

from __future__ import annotations

import datetime
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from identity_core.authn import federation as fedmod
from identity_core.authn.federation import FederationError, HttpTransport, TransportError
from identity_core.errors import (
    Conflict,
    InvalidCredentials,
    NotFound,
    RateLimited,
    TokenError,
    ValidationError,
)
from tests.conftest import STRONG
from tests.support.idp import Key, SimIdP, b64u

REDIRECT = "https://app.test/callback"


class Fed:
    def __init__(self, core, world, idp: SimIdP):
        self.core, self.w, self.idp, self.a, self.b = core, world, idp, world.a, world.b
        core.federation.transport = idp

    def register(self, org=None, name="corp", **kw):
        args = dict(issuer=self.idp.issuer, client_id=self.idp.client_id, client_secret=self.idp.client_secret, redirect_uri=self.idp.redirect_uri,
                    authorization_endpoint=self.idp.authorization_endpoint, token_endpoint=self.idp.token_endpoint, jwks_uri=self.idp.jwks_uri,
                    jit=True, actor="t")
        args.update(kw)
        return self.core.federation.register_provider(org or self.a, name, **args)

    def begin(self, org="acme", name="corp"):
        return self.core.federation.begin(org, name)

    def signin(self, org="acme", name="corp", **claims):
        b = self.begin(org, name)
        code, state = self.idp.login(b["authorization_url"], **claims)
        return self.core.federation.callback(org, name, state=state, code=code)

    def fail(self, reason: str, org="acme", name="corp", **claims):
        with pytest.raises(FederationError) as ei:
            self.signin(org, name, **claims)
        assert ei.value.reason == reason, ei.value.reason
        assert str(ei.value) == "federated sign-in failed" and ei.value.status == 401
        return ei.value

    def reasons(self, org=None):
        return [e["detail"]["reason"] for e in self.core.events.query(org or self.a, kind="federation_failure", limit=200)]


@pytest.fixture
def fed(core, world, clock):
    f = Fed(core, world, SimIdP(clock=clock.now))
    f.register()
    return f


# ================================================================== provider registration
def test_registration_stores_the_client_secret_sealed_and_never_returns_it(fed, core):
    p = core.federation.get_provider(fed.a, "corp")
    assert p["has_client_secret"] and "client_secret" not in p and "client_secret_sealed" not in p and p["token_auth"] == "basic"
    raw = core.db.one("SELECT config FROM federation_providers")["config"]
    assert "rp-secret" not in raw and "client_secret_sealed" in raw
    assert [x["name"] for x in core.federation.list_providers(fed.a)] == ["corp"] and core.federation.list_providers(fed.b) == []
    with pytest.raises(NotFound):
        core.federation.get_provider(fed.b, "corp")


@pytest.mark.parametrize("kw", [
    {"jwks_uri": None}, {"jwks": {"keys": []}}, {"jwks": {"keys": [{"kty": "oct", "k": "AAAA"}]}},
    {"issuer": "http://idp.example"}, {"token_endpoint": "ftp://idp.example/t"}, {"authorization_endpoint": "https://idp.example/a#x"},
    {"redirect_uri": "https://app.test/cb\r\nx"}, {"allowed_algs": ["none"]}, {"allowed_algs": ["HS256"]}, {"allowed_algs": []},
    {"scopes": ["email"]}, {"scopes": ["openid", "bad scope"]}, {"token_auth": "basic", "client_secret": None}, {"token_auth": "none"},
    {"link_by_verified_email": True}, {"subject_claim": "bad claim"}, {"allowed_email_domains": ["a b"]}, {"client_id": ""},
])
def test_registration_validation(fed, kw):
    with pytest.raises(ValidationError):
        fed.register(name="x", **kw)


def test_registration_conflicts_and_unknown_org(fed, core):
    with pytest.raises(Conflict):
        fed.register()
    with pytest.raises(NotFound):
        fed.register(org="org_nope", name="y")
    core.orgs.set_state(fed.b, "suspended")
    with pytest.raises(NotFound):
        fed.register(org=fed.b, name="y")


def test_disabled_provider_and_inactive_org_cannot_begin_or_complete(fed, core):
    b = fed.begin()
    code, state = fed.idp.login(b["authorization_url"])
    core.federation.set_provider_state(fed.a, "corp", "disabled", actor="t")
    with pytest.raises(NotFound):
        fed.begin()
    with pytest.raises(FederationError) as e:
        core.federation.callback("acme", "corp", state=state, code=code)
    assert e.value.reason == "provider_unavailable"
    core.federation.set_provider_state(fed.a, "corp", "active", actor="t")
    core.orgs.set_state(fed.a, "suspended")
    with pytest.raises(NotFound):
        fed.begin()
    with pytest.raises(NotFound):
        core.federation.set_provider_state(fed.a, "ghost", "active", actor="t")
    with pytest.raises(ValidationError):
        core.federation.set_provider_state(fed.a, "corp", "weird", actor="t")


# ================================================================== the happy path
def test_first_login_provisions_a_federated_user_and_issues_a_session(fed, core):
    fed.idp.claims_hook = lambda c: {**c, "name": "Carol C"}
    out = fed.signin(sub="idp-user-1", preferred_username="carol", email="carol@corp.test", email_verified=True)
    assert out["created"] is True and out["token_type"] == "Bearer"
    v = core.tokens.verify_access(out["access_token"])
    assert v.principal_id == out["principal_id"] and v.amr == ("fed",) and v.org_id == fed.a
    u = core.principals.get(fed.a, out["principal_id"])
    assert u["state"] == "active" and u["username"] == "carol" and u["email"] == "carol@corp.test" and u["display_name"] == "Carol C" and not u["has_password"]
    assert core.federation.links(fed.a) == [{"provider": "corp", "subject": "idp-user-1", "principal_id": u["id"], "created_at": core.clock.now()}]
    ev = core.events.query(fed.a, kind="login_success")
    assert ev[0]["detail"] == {"created": True, "federated": "corp"}
    with pytest.raises(InvalidCredentials):  # passwords cannot be used for a federated-only account
        core.auth.login("acme", "carol", STRONG)


def test_second_login_reuses_the_linked_account(fed, core):
    a = fed.signin(sub="s1", preferred_username="carol")
    b = fed.signin(sub="s1", preferred_username="renamed-at-idp")
    assert b["created"] is False and b["principal_id"] == a["principal_id"]
    assert core.principals.get(fed.a, a["principal_id"])["username"] == "carol"  # profile claims never rewrite local identity
    assert len(core.principals.list(fed.a)) == 1


def test_authorization_url_carries_unique_state_nonce_and_pkce_and_no_secret(fed):
    urls = [fed.begin() for _ in range(3)]
    assert len({u["state"] for u in urls}) == 3
    for u in urls:
        assert "rp-secret" not in u["authorization_url"] and u["authorization_url"].startswith("https://idp.example/authorize?")
        assert "code_challenge_method=S256" in u["authorization_url"] and "scope=email%20openid%20profile" in u["authorization_url"]


@pytest.mark.parametrize("alg", ["ES256", "EdDSA", "RS256"])
def test_all_supported_signature_algorithms_validate(core, world, clock, alg):
    f = Fed(core, world, SimIdP(clock=clock.now, alg=alg))
    f.register()
    assert f.signin(sub="x")["created"]


@pytest.mark.parametrize("auth,secret", [("basic", "rp-secret"), ("post", "rp-secret"), ("none", None)])
def test_token_endpoint_client_authentication_methods(core, world, clock, auth, secret):
    f = Fed(core, world, SimIdP(clock=clock.now, client_secret=secret))
    f.register(client_secret=secret, token_auth=auth)
    assert f.signin(sub="x")["created"]
    sent = next(r for r in reversed(f.idp.requests) if r[0] == "POST")[2]
    assert ("Authorization" in sent["headers"]) == (auth == "basic")
    assert ("client_secret" in sent["data"]) == (auth == "post")
    assert sent["data"]["code_verifier"] and "client_id" in sent["data"] or auth == "basic"


def test_pinned_jwks_need_no_network(fed, core):
    fed.register(name="pinned", jwks_uri=None, jwks=fed.idp.jwks())
    n = len(fed.idp.requests)
    assert fed.signin(name="pinned", sub="p1")["created"]
    assert not any(r[0] == "GET" for r in fed.idp.requests[n:])


# ================================================================== state, nonce, code, mix-up
def test_state_is_single_use(fed, core):
    b = fed.begin()
    code, state = fed.idp.login(b["authorization_url"])
    assert core.federation.callback("acme", "corp", state=state, code=code)["created"]
    with pytest.raises(FederationError) as e:
        core.federation.callback("acme", "corp", state=state, code=code)
    assert e.value.reason == "state_invalid"


def test_a_failed_callback_still_burns_the_state(fed, core):
    b = fed.begin()
    code, state = fed.idp.login(b["authorization_url"], iss="https://evil.test")
    with pytest.raises(FederationError):
        core.federation.callback("acme", "corp", state=state, code=code)
    code2, _ = fed.idp.login(fed.begin()["authorization_url"])
    with pytest.raises(FederationError) as e:
        core.federation.callback("acme", "corp", state=state, code=code2)
    assert e.value.reason == "state_invalid"


def test_state_expires(fed, core, clock):
    b = fed.begin()
    code, state = fed.idp.login(b["authorization_url"])
    clock.advance(core.settings.federation_state_ttl)
    with pytest.raises(FederationError) as e:
        core.federation.callback("acme", "corp", state=state, code=code)
    assert e.value.reason == "state_invalid"


@pytest.mark.parametrize("state", [None, "", "short", 5, ["x" * 20], "x" * 300, "A" * 43])
def test_garbage_state_values(fed, core, state):
    with pytest.raises(FederationError):
        core.federation.callback("acme", "corp", state=state, code="c")


def test_state_is_bound_to_org_and_provider(fed, core):
    fed.register(org=fed.b, name="corp")
    fed.register(name="other")
    for org, prov in (("globex", "corp"), ("acme", "other")):
        code, state = fed.idp.login(fed.begin()["authorization_url"])
        with pytest.raises(FederationError) as e:
            core.federation.callback(org, prov, state=state, code=code)
        assert e.value.reason == "state_binding"
    code, state = fed.idp.login(fed.begin()["authorization_url"])
    with pytest.raises(FederationError):
        core.federation.callback("globex", "corp", state=state, code=code)
    with pytest.raises(FederationError):  # and the burned state cannot then be used at the right place either
        core.federation.callback("acme", "corp", state=state, code=code)
    assert core.principals.list(fed.b) == []


def test_unknown_org_and_provider_names(fed, core):
    for org, prov in (("nope", "corp"), (None, "corp"), ("acme", "ghost"), ("acme", None)):
        with pytest.raises(FederationError):
            core.federation.callback(org, prov, state="x" * 43, code="c")  # type: ignore[arg-type]


def test_nonce_mismatch_missing_and_non_string(fed):
    fed.idp.claims_hook = lambda c: {**c, "nonce": "attacker-nonce-value-xxxxxxxx"}
    fed.fail("id_token_nonce")
    fed.idp.claims_hook = lambda c: {k: v for k, v in c.items() if k != "nonce"}
    fed.fail("id_token_nonce")
    fed.idp.claims_hook = lambda c: {**c, "nonce": 5}
    fed.fail("id_token_nonce")


def test_id_token_from_another_session_cannot_be_replayed_into_this_one(fed):
    """Nonce binds the token to the browser session that began the flow."""
    stolen = {}

    def capture(c):
        stolen.setdefault("claims", dict(c))
        return c

    fed.idp.claims_hook = capture
    fed.signin(sub="victim")
    fed.idp.claims_hook = lambda c: {**stolen["claims"], "iat": c["iat"], "exp": c["exp"], "nbf": c["nbf"]}  # old nonce, fresh timestamps
    fed.fail("id_token_nonce")


def test_authorization_code_replay_at_the_idp_fails_closed(fed, core):
    code, s1 = fed.idp.login(fed.begin()["authorization_url"])
    core.federation.callback("acme", "corp", state=s1, code=code)
    _, s2 = fed.idp.login(fed.begin()["authorization_url"])
    with pytest.raises(FederationError) as e:
        core.federation.callback("acme", "corp", state=s2, code=code)  # the stolen code with a fresh state
    assert e.value.reason == "token_endpoint_unreachable"


def test_rfc9207_issuer_parameter_mix_up_defence(fed, core):
    code, state = fed.idp.login(fed.begin()["authorization_url"])
    with pytest.raises(FederationError) as e:
        core.federation.callback("acme", "corp", state=state, code=code, iss="https://evil-idp.test")
    assert e.value.reason == "issuer_mixup"
    code, state = fed.idp.login(fed.begin()["authorization_url"])
    assert core.federation.callback("acme", "corp", state=state, code=code, iss=fed.idp.issuer)["created"]
    code, state = fed.idp.login(fed.begin()["authorization_url"])
    with pytest.raises(FederationError):
        core.federation.callback("acme", "corp", state=state, code=code, iss=["x"])


def test_idp_error_response_and_bad_code(fed, core):
    _, state = fed.idp.login(fed.begin()["authorization_url"])
    with pytest.raises(FederationError) as e:
        core.federation.callback("acme", "corp", state=state, error="access_denied")
    assert e.value.reason == "idp_error"
    for bad in (None, "", 5, "c" * 3000):
        _, state = fed.idp.login(fed.begin()["authorization_url"])
        with pytest.raises(FederationError) as e:
            core.federation.callback("acme", "corp", state=state, code=bad)
        assert e.value.reason == "bad_code"


def test_pending_state_flood_is_capped(fed, monkeypatch):
    monkeypatch.setattr(fedmod, "MAX_PENDING_STATES", 3)
    for _ in range(3):
        fed.begin()
    with pytest.raises(RateLimited):
        fed.begin()


def test_expired_state_rows_are_pruned(fed, core, clock):
    fed.begin()
    clock.advance(core.settings.federation_state_ttl + 3601)
    fed.begin()
    assert core.db.one("SELECT COUNT(*) n FROM federation_states")["n"] == 1


# ================================================================== id_token attacks
def test_wrong_issuer_audience_and_time_claims(fed, clock):
    cases = [
        ("id_token_bad_issuer", lambda c: {**c, "iss": "https://evil.test"}),
        ("id_token_bad_issuer", lambda c: {**c, "iss": c["iss"] + "/"}),
        ("id_token_bad_audience", lambda c: {**c, "aud": "someone-else"}),
        ("id_token_bad_audience", lambda c: {**c, "aud": ["a", "b"]}),
        ("id_token_bad_audience", lambda c: {**c, "aud": 5}),
        ("id_token_expired", lambda c: {**c, "exp": c["iat"] - 100}),
        ("id_token_missing_exp", lambda c: {k: v for k, v in c.items() if k != "exp"}),
        ("id_token_missing_exp", lambda c: {**c, "exp": "soon"}),
        ("id_token_not_yet_valid", lambda c: {**c, "nbf": c["iat"] + 3600}),
        ("id_token_not_yet_valid", lambda c: {**c, "iat": c["iat"] + 3600}),
        ("id_token_missing_iat", lambda c: {k: v for k, v in c.items() if k != "iat"}),
        ("id_token_azp", lambda c: {**c, "aud": [c["aud"], "other"]}),
        ("id_token_azp", lambda c: {**c, "azp": "other"}),
        ("missing_subject", lambda c: {k: v for k, v in c.items() if k != "sub"}),
        ("missing_subject", lambda c: {**c, "sub": ""}),
        ("missing_subject", lambda c: {**c, "sub": 12}),
        ("missing_subject", lambda c: {**c, "sub": "s" * 300}),
    ]
    for reason, hook in cases:
        fed.idp.claims_hook = hook
        fed.fail(reason)
    fed.idp.claims_hook = lambda c: {**c, "aud": [c["aud"], "other"], "azp": c["aud"]}
    assert fed.signin(sub="multi-aud")["created"]


def test_expiry_is_judged_against_the_relying_partys_clock_with_bounded_leeway(fed, clock, core):
    fed.idp.claims_hook = lambda c: {**c, "exp": c["iat"] - core.settings.clock_leeway + 1}
    assert fed.signin(sub="slightly-late")["created"]
    fed.idp.claims_hook = lambda c: {**c, "exp": c["iat"] - core.settings.clock_leeway - 1}
    fed.fail("id_token_expired")


def test_alg_none_and_symmetric_algorithms_are_refused(fed):
    for alg in ("none", "None", "NONE", "HS256", "HS512", "PS256", "ES384", ""):
        fed.idp.header_hook = lambda h, a=alg: {**h, "alg": a}
        e = pytest.raises(FederationError, fed.signin, sub="x").value
        assert e.reason in ("id_token_alg_not_allowed", "id_token_malformed", "id_token_bad_signature", "id_token_alg_mismatch"), (alg, e.reason)


def test_hs256_signed_with_the_public_key_material_is_refused(fed):
    """Classic RS/ES to HS confusion: sign with the public JWK bytes as an HMAC secret."""
    import hashlib
    import hmac
    import json

    jwk_bytes = json.dumps(fed.idp.key.jwk).encode()

    def mint(c):
        return c

    fed.idp.claims_hook = mint
    orig = fed.idp.mint

    def hs_mint(**kw):
        tok = orig(**kw)
        h, p, _ = tok.split(".")
        header = b64u(json.dumps({"alg": "HS256", "typ": "JWT", "kid": fed.idp.key.kid}, separators=(",", ":")).encode())
        sig = hmac.new(jwk_bytes, f"{header}.{p}".encode(), hashlib.sha256).digest()
        return f"{header}.{p}.{b64u(sig)}"

    fed.idp.mint = hs_mint  # type: ignore[method-assign]
    fed.fail("id_token_alg_not_allowed")


def test_header_alg_must_match_the_algorithm_implied_by_the_key(fed):
    """The IdP key is ES256; a token labelled EdDSA or RS256 must not be verified with it."""
    for alg in ("EdDSA", "RS256"):
        fed.idp.header_hook = lambda h, a=alg: {**h, "alg": a}
        fed.fail("id_token_unknown_key")  # JWK alg ES256 does not match the label, so it is not even a candidate
    # JWK without an alg member: candidate selection passes, the key-type check must catch it
    keys = fed.idp.jwks()
    del keys["keys"][0]["alg"]
    fed.register(name="noalg", jwks_uri=None, jwks=keys)
    fed.idp.header_hook = lambda h: {**h, "alg": "EdDSA"}
    fed.fail("id_token_alg_mismatch", name="noalg")


def test_provider_algorithm_allowlist_is_enforced(core, world, clock):
    f = Fed(core, world, SimIdP(clock=clock.now, alg="ES256"))
    f.register(allowed_algs=["EdDSA"])
    f.fail("id_token_alg_not_allowed")


def test_signature_from_a_foreign_key_with_the_idps_kid_is_rejected(fed):
    fed.idp.sign_with = Key("ES256", fed.idp.key.kid)
    fed.fail("id_token_bad_signature")


def test_unknown_kid_triggers_one_refetch_and_then_succeeds_after_idp_rotation(fed, clock):
    fed.signin(sub="before")
    fetches = fed.idp.jwks_fetches
    new = Key("ES256", "idp-key-2")
    fed.idp.extra_keys.append(new)
    fed.idp.sign_with = new
    clock.advance(fedmod.JWKS_REFETCH_MIN_INTERVAL + 1)
    assert fed.signin(sub="after")["created"]
    assert fed.idp.jwks_fetches == fetches + 1


def test_unknown_kid_flood_does_not_hammer_the_idp(fed, clock):
    fed.signin(sub="warm")
    fetches = fed.idp.jwks_fetches
    fed.idp.sign_with = Key("ES256", "ghost-key")
    for _ in range(5):
        fed.fail("id_token_unknown_key")
    assert fed.idp.jwks_fetches == fetches  # inside the minimum refetch interval: served from cache


def test_jwks_are_cached_and_refetched_after_ttl(fed, core, clock):
    fed.signin(sub="a")
    n = fed.idp.jwks_fetches
    fed.signin(sub="b")
    assert fed.idp.jwks_fetches == n
    clock.advance(core.settings.federation_jwks_ttl + 1)
    fed.signin(sub="c")
    assert fed.idp.jwks_fetches == n + 1


def test_jwks_outage_uses_the_stale_cache_but_a_cold_start_fails_closed(fed, core, clock):
    fed.signin(sub="a")
    clock.advance(core.settings.federation_jwks_ttl + 1)
    fed.idp.fail_jwks = True
    assert fed.signin(sub="b")["created"]
    fed.register(name="cold")
    fed.fail("jwks_unreachable", name="cold")


@pytest.mark.parametrize("hdr", [{"jku": "https://evil.test/jwks"}, {"jwk": {"kty": "EC"}}, {"x5u": "https://evil.test/c"}, {"x5c": ["AAAA"]}, {"crit": ["exp"]}, {"zip": "DEF"}])
def test_header_supplied_keys_and_critical_extensions_are_refused(fed, hdr):
    fed.idp.header_hook = lambda h: {**h, **hdr}
    fed.fail("id_token_forbidden_header")


def test_missing_kid_is_accepted_only_when_exactly_one_key_could_have_signed(fed):
    fed.idp.header_hook = lambda h: {k: v for k, v in h.items() if k != "kid"}
    assert fed.signin(sub="one-key")["created"]
    fed.idp.extra_keys.append(Key("ES256", "idp-key-2"))
    fed.register(name="two", jwks_uri=None, jwks=fed.idp.jwks())
    fed.fail("id_token_ambiguous_key", name="two")


def test_encryption_only_keys_are_not_signature_candidates(fed):
    jwks = fed.idp.jwks()
    jwks["keys"][0]["use"] = "enc"
    fed.register(name="enc", jwks_uri=None, jwks=jwks)
    fed.fail("id_token_unknown_key", name="enc")


def test_at_hash_is_verified_when_present(fed):
    fed.idp.claims_hook = lambda c: {**c, "at_hash": "AAAAAAAAAAAAAAAAAAAAAA"}
    fed.fail("id_token_at_hash")
    fed.idp.claims_hook = lambda c: {**c, "at_hash": 5}
    fed.fail("id_token_at_hash")
    fed.idp.claims_hook = lambda c: {k: v for k, v in c.items() if k != "at_hash"}
    fed.idp.mint = (lambda orig: lambda **kw: orig(**{**kw, "access_token": None}))(fed.idp.mint)  # type: ignore[method-assign]
    assert fed.signin(sub="no-at-hash")["created"]


@pytest.mark.parametrize("resp", [
    lambda r: {k: v for k, v in r.items() if k != "id_token"}, lambda r: {**r, "id_token": 5}, lambda r: {**r, "token_type": "mac"},
    lambda r: {k: v for k, v in r.items() if k != "token_type"}, lambda r: {**r, "id_token": "a.b"}, lambda r: {**r, "id_token": "a.b.c"},
    lambda r: {**r, "id_token": r["id_token"][:-4]}, lambda r: {**r, "id_token": "x" * 20000},
])
def test_malformed_token_responses_fail_closed(fed, resp):
    fed.idp.token_response_hook = resp
    with pytest.raises(FederationError):
        fed.signin(sub="x")


def test_token_endpoint_outage_fails_closed(fed):
    fed.idp.fail_token_endpoint = True
    fed.fail("token_endpoint_unreachable")


def test_failures_are_uniform_for_clients_and_detailed_in_security_events(fed, core):
    fed.idp.claims_hook = lambda c: {**c, "iss": "https://evil.test"}
    fed.fail("id_token_bad_issuer")
    fed.idp.claims_hook = None
    assert fed.reasons() == ["id_token_bad_issuer"]
    assert core.events.query(fed.a, kind="federation_failure")[0]["severity"] == "warning"
    assert core.metrics.get("identity_federation_total", result="failure") == 1


# ================================================================== account resolution
def test_no_link_and_no_jit_means_no_login(fed, core):
    fed.register(name="strict", jit=False)
    fed.fail("no_link", name="strict", sub="stranger")
    assert core.principals.list(fed.a) == []


def test_explicit_link_lets_an_existing_local_user_sign_in_via_the_idp(fed, core, world):
    fed.register(name="strict", jit=False)
    u = world.user(fed.a, "alice")
    core.federation.link(fed.a, "strict", "idp-alice", u["id"], actor="t")
    out = fed.signin(name="strict", sub="idp-alice")
    assert out["principal_id"] == u["id"] and out["created"] is False
    assert core.tokens.verify_access(out["access_token"]).principal_id == u["id"]


def test_link_rules(fed, core, world):
    u, v = world.user(fed.a, "alice"), world.user(fed.a, "bob")
    core.federation.link(fed.a, "corp", "s1", u["id"], actor="t")
    with pytest.raises(Conflict):
        core.federation.link(fed.a, "corp", "s1", v["id"], actor="t")  # subject already taken
    with pytest.raises(Conflict):
        core.federation.link(fed.a, "corp", "s2", u["id"], actor="t")  # one subject per user per provider
    with pytest.raises(NotFound):
        core.federation.link(fed.a, "corp", "s9", world.user(fed.b, "mallory")["id"], actor="t")  # cross tenant
    svc, _ = core.principals.create_service(fed.a, "robot")
    with pytest.raises(NotFound):
        core.federation.link(fed.a, "corp", "s9", svc["id"], actor="t")
    with pytest.raises(NotFound):
        core.federation.link(fed.a, "ghost", "s9", v["id"], actor="t")
    with pytest.raises(NotFound):
        core.federation.unlink(fed.a, "corp", "nope", actor="t")
    core.federation.unlink(fed.a, "corp", "s1", actor="t")
    assert core.federation.links(fed.a, principal_id=u["id"]) == []
    with pytest.raises(ValidationError):
        core.federation.link(fed.a, "corp", "", v["id"], actor="t")


def test_unlinked_identity_loses_access_on_next_login(fed, core):
    out = fed.signin(sub="s1")
    core.federation.unlink(fed.a, "corp", "s1", actor="t")
    fed.register(name="strict", jit=False)  # a JIT provider would simply create a fresh account, so check the strict one
    fed.fail("no_link", name="strict", sub="s1")
    assert out["principal_id"]


def test_inactive_accounts_cannot_sign_in(fed, core):
    out = fed.signin(sub="s1")
    pid = out["principal_id"]
    for state in ("suspended", "disabled"):
        core.principals.transition(fed.a, pid, state, actor="t")
        fed.fail("account_inactive", sub="s1")
        core.principals.transition(fed.a, pid, "active", actor="t")
    assert fed.signin(sub="s1")["principal_id"] == pid
    core.principals.transition(fed.a, pid, "deleted", actor="t")
    assert core.federation.links(fed.a) == []  # tombstoning removes the link


def test_suspended_org_blocks_federated_sign_in(fed, core):
    b = fed.begin()
    code, state = fed.idp.login(b["authorization_url"])
    core.orgs.set_state(fed.a, "suspended")
    with pytest.raises(FederationError):
        core.federation.callback("acme", "corp", state=state, code=code)


def test_jit_never_adopts_an_existing_local_account_with_the_same_username(fed, core, world):
    victim = world.user(fed.a, "carol")
    fed.fail("username_conflict", sub="attacker-sub", preferred_username="carol")
    fed.fail("username_conflict", sub="attacker-sub", preferred_username="CAROL")
    assert core.federation.links(fed.a) == [] and core.principals.get(fed.a, victim["id"])["state"] == "active"


def test_jit_username_fallbacks_and_sanitising(fed, core):
    a = fed.signin(sub="s1", preferred_username=None, email="dave.d@corp.test", email_verified=True)
    assert core.principals.get(fed.a, a["principal_id"])["username"] == "dave.d"
    b = fed.signin(sub="s2", preferred_username="we ird/name!")
    assert core.principals.get(fed.a, b["principal_id"])["username"] == "we_ird_name_"
    fed.fail("no_username", sub="s3", preferred_username=None)


def test_unverified_email_is_not_stored_on_a_jit_account(fed, core):
    out = fed.signin(sub="s1", preferred_username="erin", email="erin@corp.test", email_verified=False)
    assert core.principals.get(fed.a, out["principal_id"])["email"] is None


def test_jit_domain_allowlist_requires_a_verified_email_in_an_allowed_domain(fed):
    fed.register(name="dom", allowed_email_domains=["corp.test"])
    fed.fail("email_domain_not_allowed", name="dom", sub="a", preferred_username="a1", email="a@evil.test", email_verified=True)
    fed.fail("email_domain_not_allowed", name="dom", sub="b", preferred_username="b1", email="b@corp.test", email_verified=False)
    fed.fail("email_domain_not_allowed", name="dom", sub="c", preferred_username="c1")
    fed.fail("email_domain_not_allowed", name="dom", sub="d", preferred_username="d1", email="d@corp.test", email_verified="true")
    assert fed.signin(name="dom", sub="e", preferred_username="e1", email="e@CORP.test", email_verified=True)["created"]


def test_link_by_verified_email_is_opt_in_and_requires_every_condition(fed, core, world):
    alice = world.user(fed.a, "alice", email="alice@corp.test")
    # default: no email linking. The unknown subject becomes a separate account, never alice.
    out = fed.signin(sub="x1", preferred_username="alice2", email="alice@corp.test", email_verified=False)
    assert out["principal_id"] != alice["id"]
    fed.register(name="lbe", link_by_verified_email=True, allowed_email_domains=["corp.test"], jit=False)
    base = dict(preferred_username="zz", email="alice@corp.test")
    fed.fail("no_link", name="lbe", sub="y1", email_verified=False, **base)
    fed.fail("no_link", name="lbe", sub="y2", email_verified="true", **base)  # strings are not booleans
    fed.fail("no_link", name="lbe", sub="y3", **base)
    fed.fail("no_link", name="lbe", sub="y4", email_verified=True, preferred_username="zz", email="alice@evil.test")
    assert core.federation.links(fed.a, principal_id=alice["id"]) == []
    ok = fed.signin(name="lbe", sub="y5", email_verified=True, **base)
    assert ok["principal_id"] == alice["id"] and ok["created"] is False
    assert core.federation.links(fed.a, principal_id=alice["id"])[0]["subject"] == "y5"


def test_link_by_email_cannot_rebind_an_already_linked_user_or_resolve_ambiguity(fed, core, world):
    alice = world.user(fed.a, "alice", email="shared@corp.test")
    fed.register(name="lbe", link_by_verified_email=True, allowed_email_domains=["corp.test"], jit=False)
    core.federation.link(fed.a, "lbe", "original", alice["id"], actor="t")
    fed.fail("link_conflict", name="lbe", sub="attacker", email="shared@corp.test", email_verified=True)
    core.federation.unlink(fed.a, "lbe", "original", actor="t")
    world.user(fed.a, "alice-twin", email="shared@corp.test")
    fed.fail("ambiguous_email", name="lbe", sub="attacker", email="shared@corp.test", email_verified=True)


def test_link_by_email_ignores_deleted_accounts_and_other_tenants(fed, core, world):
    other = world.user(fed.b, "mallory", email="m@corp.test")
    fed.register(name="lbe", link_by_verified_email=True, allowed_email_domains=["corp.test"], jit=False)
    fed.fail("no_link", name="lbe", sub="s", email="m@corp.test", email_verified=True)
    assert core.federation.links(fed.b, principal_id=other["id"]) == []


def test_same_subject_at_two_tenants_resolves_to_different_accounts(fed, core):
    fed.register(org=fed.b, name="corp")
    a = fed.signin("acme", sub="shared-sub", preferred_username="u")
    b = fed.signin("globex", sub="shared-sub", preferred_username="u")
    assert a["principal_id"] != b["principal_id"]
    assert core.tokens.verify_access(a["access_token"]).org_id == fed.a and core.tokens.verify_access(b["access_token"]).org_id == fed.b


def test_federated_sessions_can_be_killed_like_any_other(fed, core):
    out = fed.signin(sub="s1")
    v = core.tokens.verify_access(out["access_token"])
    core.sessions.kill(fed.a, v.session_id, actor="t")
    with pytest.raises(TokenError):
        core.tokens.verify_access(out["access_token"])
    with pytest.raises(TokenError):
        core.auth.refresh(out["refresh_token"])


# ================================================================== the real HTTP transport
@pytest.mark.parametrize("url", [
    "http://127.0.0.1:1/x", "https://127.0.0.1/x", "https://localhost/x", "https://169.254.169.254/latest/meta-data", "https://10.0.0.5/x",
    "https://192.168.1.1/x", "https://172.16.0.1/x", "https://[::1]/x", "https://[::ffff:127.0.0.1]/x", "https://0.0.0.0/x",
    "https://100.64.0.1/x", "https://[fe80::1]/x", "https://[fc00::1]/x", "https://224.0.0.1/x",
])
def test_ssrf_destinations_are_refused_before_any_connection(url):
    t = HttpTransport()
    with pytest.raises(TransportError):
        t.get_json(url)
    with pytest.raises(TransportError):
        t.post_form(url, {"a": "b"}, {})


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.com/x", "gopher://x/", "https://user:pw@example.com/x", "https:///x", "//example.com", "javascript:1", "https://example.com:99999/"])
def test_non_http_schemes_and_malformed_urls_are_refused(url):
    with pytest.raises(TransportError):
        HttpTransport().get_json(url)


def test_loopback_http_works_only_when_private_networks_are_allowed():
    idp = SimIdP()
    srv = idp.serve()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        assert HttpTransport(allow_private=True).get_json(base + "/jwks") == idp.jwks()
        with pytest.raises(TransportError):
            HttpTransport().get_json(base + "/jwks")
    finally:
        srv.shutdown()


def test_redirects_oversize_and_non_json_responses_are_refused():
    idp = SimIdP()
    for kw in ({"redirect_to": "http://169.254.169.254/"}, {"oversize": True}, {"non_json": True}):
        srv = idp.serve(**kw)
        try:
            with pytest.raises(TransportError):
                HttpTransport(allow_private=True).get_json(f"http://127.0.0.1:{srv.server_address[1]}/jwks")
        finally:
            srv.shutdown()


def test_slow_server_times_out():
    idp = SimIdP()
    srv = idp.serve(delay=1.5)
    try:
        with pytest.raises(TransportError):
            HttpTransport(allow_private=True, timeout=0.3).get_json(f"http://127.0.0.1:{srv.server_address[1]}/jwks")
    finally:
        srv.shutdown()


def _selfsigned(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False).sign(key, hashes.SHA256()))
    cf, kf = tmp_path / "c.pem", tmp_path / "k.pem"
    cf.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kf.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cf, kf


def test_tls_certificates_are_verified_unless_explicitly_trusted(tmp_path):
    cf, kf = _selfsigned(tmp_path)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = b'{"keys":[]}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), H)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cf, kf)
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"https://localhost:{srv.server_address[1]}/jwks"
    try:
        with pytest.raises(TransportError):
            HttpTransport(allow_private=True).get_json(url)  # untrusted certificate: default verification must refuse
        trusting = ssl.create_default_context(cafile=str(cf))
        assert HttpTransport(allow_private=True, ssl_context=trusting).get_json(url) == {"keys": []}
        wrong_host = f"https://127.0.0.1:{srv.server_address[1]}/jwks"
        with pytest.raises(TransportError):
            HttpTransport(allow_private=True, ssl_context=trusting).get_json(wrong_host)  # hostname must match the certificate
    finally:
        srv.shutdown()


def test_end_to_end_over_real_http_with_the_simulated_idp(core, world, clock):
    idp = SimIdP(clock=clock.now)
    srv = idp.serve()
    idp.issuer = f"http://127.0.0.1:{srv.server_address[1]}"
    core.federation.transport = HttpTransport(allow_private=True, timeout=3)
    f = Fed.__new__(Fed)
    f.core, f.w, f.idp, f.a, f.b = core, world, idp, world.a, world.b
    # the sim's endpoint properties follow issuer; real server only serves /jwks and POST /token
    try:
        f.register()
        out = f.signin(sub="http-user", preferred_username="net")
        assert out["created"] and core.tokens.verify_access(out["access_token"]).amr == ("fed",)
    finally:
        srv.shutdown()


def test_default_transport_is_the_hardened_one_and_follows_settings(core):
    t = FederationServiceTransport.of(core)
    assert isinstance(t, HttpTransport) and t.allow_private is False and t.timeout == core.settings.federation_http_timeout


class FederationServiceTransport:
    @staticmethod
    def of(core):
        from identity_core.authn.federation import FederationService

        return FederationService(core).transport

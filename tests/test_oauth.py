"""OAuth 2.0 authorization server and OpenID Connect provider: registration, authorization endpoint, token
endpoint, discovery, JWKS, UserInfo, and the attacks that matter (code replay, PKCE downgrade, redirect
manipulation, client confusion, token substitution, algorithm downgrade)."""

from __future__ import annotations

import base64
import json
import threading
from urllib.parse import parse_qs, urlsplit

import pytest

from identity_core.authn.oauth import OAuthError, parse_scope, pkce_challenge
from identity_core.authn.totp import totp as totp_now  # noqa: F401
from identity_core.clock import FakeClock
from identity_core.core import Core
from identity_core.errors import NotFound, TokenError, ValidationError
from identity_core.vault import KeyVault
from tests.conftest import STRONG, World, make_settings
from tests.support.oidc import b64u, check_id_token, half_hash, pkce_pair, verify_with_jwks

CB = "https://app.test/cb"


class Env:
    def __init__(self, core: Core, world: World):
        self.core, self.world, self.o = core, world, core.oauth
        self.alice = world.user(world.a, "alice")
        self.who = self.login("acme", "alice")
        self.pub = self.o.register_client(world.a, "spa", kind="public", redirect_uris=[CB], scopes=["openid", "profile", "email"], actor="t")
        self.conf = self.o.register_client(world.a, "web", kind="confidential", redirect_uris=[CB, "https://app.test/cb2"],
                                           scopes=["openid", "profile", "email", "offline"], actor="t")

    def login(self, org, name, pw=STRONG):
        ts = self.core.auth.login(org, name, pw).tokens
        return self.core.tokens.verify_access(ts.access_token)

    def authorize(self, client, *, who=None, scope="openid profile", nonce="n-0S6_WzA2Mj", state="st-1", challenge=None, **kw):
        verifier, chal = pkce_pair()
        out = (who or self.who) and self.o.authorize(
            who or self.who, client_id=client["client_id"], redirect_uri=kw.pop("redirect_uri", CB), scope=scope, state=state,
            code_challenge=challenge or chal, code_challenge_method=kw.pop("method", "S256"), nonce=nonce, **kw)
        return verifier, out

    def exchange(self, client, code, verifier, *, redirect_uri=CB, secret="UNSET", **extra):
        if secret == "UNSET":
            secret = client.get("client_secret")
        params = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri, "code_verifier": verifier, **extra}
        return self.o.token(params, client_id=client["client_id"], client_secret=secret)

    def full_flow(self, client=None, **kw):
        client = client or self.pub
        verifier, out = self.authorize(client, **kw)
        return client, out, self.exchange(client, out["code"], verifier)

    def events(self, kind):
        return self.core.events.query(self.world.a, kind=kind)


@pytest.fixture
def env(core, world):
    return Env(core, world)


def code_error(fn, *a, **kw) -> OAuthError:
    with pytest.raises(OAuthError) as ei:
        fn(*a, **kw)
    return ei.value


# ================================================================== registration
def test_public_client_has_no_secret_confidential_secret_shown_once_and_stored_keyed(env, core):
    assert "client_secret" not in env.pub and env.pub["client_id"].startswith("cli_")
    secret = env.conf["client_secret"]
    rows = core.db.all("SELECT * FROM oauth_clients")
    blob = json.dumps([[str(v) for v in dict(r).values()] for r in rows])
    assert secret not in blob and len(secret) >= 40
    assert next(r for r in rows if r["client_id"] == env.conf["client_id"])["secret_mac"]
    assert next(r for r in rows if r["client_id"] == env.pub["client_id"])["secret_mac"] is None


@pytest.mark.parametrize("uri", [
    "https://app.test/cb#frag", "https://*.app.test/cb", "http://app.test/cb", "ftp://app.test/cb", "javascript:alert(1)",
    "//app.test/cb", "/cb", "app.test/cb", "https://user:pw@app.test/cb", "https://user@app.test/cb", "https://app.test\\@evil.test/cb",
    "https://app.test/cb\r\nSet-Cookie: x=1", "https://app.test/cb\nx", "https://app.test/ cb", "https://app.test/cb\x00", "https://app.test:99999/cb",
    "https://app.test:abc/cb", "", "https://", "data:text/html,x", "https://app.test/céb",
])
def test_unsafe_redirect_uris_are_refused_at_registration(env, uri):
    with pytest.raises(ValidationError):
        env.o.register_client(env.world.a, "bad", kind="public", redirect_uris=[uri], actor="t")


@pytest.mark.parametrize("uri", ["http://localhost/cb", "http://127.0.0.1:8080/cb", "http://[::1]:9/cb", "https://app.test:8443/a/b?x=1"])
def test_loopback_http_and_ordinary_https_redirects_are_accepted(env, uri):
    assert env.o.register_client(env.world.a, "ok", kind="public", redirect_uris=[uri], actor="t")["redirect_uris"] == [uri]


def test_registration_validation(env):
    a = env.world.a
    with pytest.raises(ValidationError):
        env.o.register_client(a, "x", kind="hybrid", redirect_uris=[CB], actor="t")
    with pytest.raises(ValidationError):
        env.o.register_client(a, "", kind="public", redirect_uris=[CB], actor="t")
    with pytest.raises(ValidationError):
        env.o.register_client(a, "x", kind="public", redirect_uris=[f"https://a.test/{i}" for i in range(11)], actor="t")
    with pytest.raises(ValidationError):
        env.o.register_client(a, "x", kind="public", redirect_uris=[CB], scopes=["Bad Scope"], actor="t")
    with pytest.raises(ValidationError):
        env.o.register_client(a, "x", kind="public", redirect_uris=[CB, 7], actor="t")  # type: ignore[list-item]
    with pytest.raises(NotFound):
        env.o.register_client("org_nope", "x", kind="public", redirect_uris=[CB], actor="t")
    env.core.orgs.set_state(a, "suspended")
    with pytest.raises(NotFound):
        env.o.register_client(a, "x", kind="public", redirect_uris=[CB], actor="t")


def test_client_state_change_is_org_scoped_and_audited(env, core):
    with pytest.raises(NotFound):
        env.o.set_client_state(env.world.b, env.pub["client_id"], "disabled", actor="t")  # another tenant cannot touch it
    with pytest.raises(ValidationError):
        env.o.set_client_state(env.world.a, env.pub["client_id"], "deleted", actor="t")
    env.o.set_client_state(env.world.a, env.pub["client_id"], "disabled", actor="t")
    assert any(e["action"] == "oauth.client.disabled" for e in core.audit.query(env.world.a, limit=200))
    assert code_error(env.authorize, env.pub).code == "invalid_request"


# ================================================================== authorization endpoint
def test_authorize_success_returns_code_state_and_issuer(env):
    _, out = env.authorize(env.pub, state="abc")
    q = parse_qs(urlsplit(out["redirect"]).query)
    assert q["code"] == [out["code"]] and q["state"] == ["abc"] and q["iss"] == ["http://idp.test"]
    assert out["redirect"].startswith(CB + "?") and "#" not in out["redirect"]


def test_authorization_code_is_stored_only_as_keyed_hash(env, core):
    _, out = env.authorize(env.pub)
    raw = out["code"].split(".", 1)[1]
    row = core.db.one("SELECT * FROM auth_codes")
    assert raw not in json.dumps({k: str(v) for k, v in dict(row).items()}) and row["secret_mac"] != raw
    assert row["expires_at"] - row["created_at"] == core.settings.auth_code_ttl


@pytest.mark.parametrize("uri", [
    "https://app.test/cb/", "https://app.test/CB", "https://app.test/cb?x=1", "http://app.test/cb", "https://app.test:444/cb",
    "https://sub.app.test/cb", "https://app.test.evil.test/cb", "https://evil.test/cb", "https://app.test/cb2", "https://app.test/cb%2f",
    "HTTPS://app.test/cb", "https://app.test/cb#x", " https://app.test/cb", "https://app.test/cb ", "", "https://app.test/cb/../cb",
    "https://app.test@evil.test/cb", "https://evil.test/https://app.test/cb",
])
def test_redirect_uri_must_match_exactly_and_is_never_redirected_to(env, uri):
    with pytest.raises(OAuthError) as ei:
        env.authorize(env.pub, redirect_uri=uri)
    assert ei.value.code == "invalid_request"  # an error page, never a redirect to the attacker's URI
    assert "redirect" not in ei.value.details


def test_second_registered_uri_is_selectable_and_not_a_prefix_match(env):
    _, out = env.authorize(env.conf, redirect_uri="https://app.test/cb2")
    assert out["redirect"].startswith("https://app.test/cb2?")


def test_unknown_disabled_and_cross_tenant_clients_are_indistinguishable_and_never_redirect(env, core, world):
    other = env.o.register_client(world.b, "theirs", kind="public", redirect_uris=[CB], actor="t")
    errs = []
    for cid in ("cli_doesnotexist", other["client_id"], None, 12, ""):
        e = code_error(env.o.authorize, env.who, client_id=cid, redirect_uri=CB, code_challenge=pkce_pair()[1], code_challenge_method="S256")
        errs.append((e.code, str(e), e.status))
    assert len(set(errs)) == 1 and errs[0][0] == "invalid_request"
    ev = env.events("cross_tenant_attempt")
    assert len(ev) == 1 and ev[0]["detail"]["client"] == other["client_id"]


def test_only_interactive_user_sessions_may_authorize(env, core, world):
    svc, secret = core.principals.create_service(world.a, "robot")
    tok = core.oauth.token({"grant_type": "client_credentials", "scope": "api"}, client_id=svc["id"], client_secret=secret)
    who = core.tokens.verify_access(tok["access_token"])
    assert code_error(env.o.authorize, who, client_id=env.pub["client_id"], redirect_uri=CB, code_challenge=pkce_pair()[1],
                      code_challenge_method="S256").code == "access_denied"


def test_authorize_refuses_when_the_session_was_revoked_after_the_token_was_verified(env, core):
    core.auth.logout(env.who.session_id)
    assert code_error(env.authorize, env.pub).code == "access_denied"


@pytest.mark.parametrize("kw,code", [
    ({"response_type": "token"}, "unsupported_response_type"), ({"response_type": "id_token"}, "unsupported_response_type"),
    ({"response_type": "code id_token"}, "unsupported_response_type"), ({"response_type": ""}, "unsupported_response_type"),
    ({"method": "plain"}, "invalid_request"), ({"method": None}, "invalid_request"), ({"method": "s256"}, "invalid_request"),
    ({"method": "S512"}, "invalid_request"), ({"scope": "openid admin"}, "invalid_scope"), ({"scope": "openid  profile"}, "invalid_scope"),
    ({"scope": "x" * 2000}, "invalid_scope"), ({"nonce": "n" * 300}, "invalid_request"), ({"state": "s" * 600}, "invalid_request"),
])
def test_authorization_errors_are_redirected_to_the_verified_uri_with_state_and_issuer(env, kw, code):
    _, out = env.authorize(env.pub, **({"state": "keep-me"} | kw))
    assert out["error"] == code and "code" not in out
    q = parse_qs(urlsplit(out["redirect"]).query)
    assert out["redirect"].startswith(CB + "?") and q["error"] == [code] and q["iss"] == ["http://idp.test"]
    if "state" not in kw and "state" in q:
        assert q["state"] == ["keep-me"]


@pytest.mark.parametrize("challenge", [None, "", "short", "A" * 42, "A" * 44, "A" * 43 + "=", "a b" + "A" * 40, "A" * 42 + "\n", 5])
def test_pkce_challenge_is_mandatory_and_must_be_a_sha256_sized_value(env, challenge):
    out = env.o.authorize(env.who, client_id=env.pub["client_id"], redirect_uri=CB, code_challenge=challenge, code_challenge_method="S256")
    assert out["error"] == "invalid_request"


def test_scope_beyond_the_clients_registration_is_refused(env):
    _, out = env.authorize(env.pub, scope="openid offline")
    assert out["error"] == "invalid_scope"


def test_query_values_are_encoded_so_state_cannot_inject_parameters_or_fragments(env):
    nasty = "x&code=attacker&error=1#frag\r\nLocation: https://evil.test"
    _, out = env.authorize(env.pub, state=nasty)
    q = parse_qs(urlsplit(out["redirect"]).query, keep_blank_values=True)
    assert q["state"] == [nasty] and q["code"] == [out["code"]] and len(q["code"]) == 1 and "\r" not in out["redirect"] and "#" not in out["redirect"]


def test_registered_query_string_is_preserved_when_building_the_redirect(env):
    c = env.o.register_client(env.world.a, "q", kind="public", redirect_uris=["https://app.test/cb?tenant=7"], actor="t")
    _, out = env.authorize(c, redirect_uri="https://app.test/cb?tenant=7")
    assert parse_qs(urlsplit(out["redirect"]).query)["tenant"] == ["7"]


def test_parse_scope():
    assert parse_scope(None) == [] and parse_scope("") == [] and parse_scope("b a a") == ["a", "b"]
    for bad in (7, "a" * 65, " a", "a ", "a\tb", "A", "a;b", " ".join(f"s{i}" for i in range(21)), ["a"]):
        with pytest.raises(OAuthError):
            parse_scope(bad)


# ================================================================== authorization code grant
def test_full_code_flow_public_client(env, core):
    client, out, tok = env.full_flow(env.pub, scope="openid profile email")
    assert tok["token_type"] == "Bearer" and tok["expires_in"] == core.settings.access_ttl and tok["refresh_token"] and tok["id_token"]
    v = core.tokens.verify_access(tok["access_token"])
    assert v.principal_id == env.alice["id"] and v.scopes == {"openid", "profile", "email"} and v.claims["client_id"] == client["client_id"]
    assert v.session_id != env.who.session_id  # the client gets its own session; the browser session stays separate
    assert v.claims["aud"] == "api.test" and v.amr == ("pwd",)


def test_full_code_flow_confidential_client(env, core):
    client, out, tok = env.full_flow(env.conf)
    assert core.tokens.verify_access(tok["access_token"]).claims["client_id"] == env.conf["client_id"]


def test_id_token_verifies_independently_against_jwks_with_all_oidc_checks(env, core):
    verifier, out = env.authorize(env.pub, nonce="the-nonce")
    tok = env.exchange(env.pub, out["code"], verifier)
    claims = check_id_token(tok["id_token"], core.keyring.jwks(), issuer="http://idp.test", client_id=env.pub["client_id"],
                            nonce="the-nonce", now=core.clock.now(), access_token=tok["access_token"])
    assert claims["sub"] == env.alice["id"] and claims["auth_time"] <= claims["iat"] and claims["amr"] == ["pwd"]
    assert claims["exp"] - claims["iat"] == core.settings.id_token_ttl and "sid" not in claims and "te" not in claims
    header, _ = verify_with_jwks(tok["id_token"], core.keyring.jwks())
    assert header["typ"] == "JWT" and header["alg"] == "ES256"


def test_id_token_at_hash_uses_sha512_half_for_eddsa_per_openid_eddsa_registration():
    clock = FakeClock()
    c = Core.open(make_settings(signing_alg="EdDSA"), vault=KeyVault.generate(), clock=clock)
    try:
        w = World(c)
        e = Env(c, w)
        verifier, out = e.authorize(e.pub)
        tok = e.exchange(e.pub, out["code"], verifier)
        header, claims = verify_with_jwks(tok["id_token"], c.keyring.jwks())
        assert header["alg"] == "EdDSA" and claims["at_hash"] == half_hash(tok["access_token"], "EdDSA")
        assert claims["at_hash"] != half_hash(tok["access_token"], "ES256")
    finally:
        c.close()


def test_no_openid_scope_means_no_id_token(env):
    _, _, tok = env.full_flow(env.pub, scope="profile")
    assert "id_token" not in tok
    _, _, tok2 = env.full_flow(env.pub, scope="")
    assert "id_token" not in tok2 and tok2["scope"] == ""


def test_id_token_omits_nonce_when_none_was_sent(env, core):
    _, _, tok = env.full_flow(env.pub, nonce=None)
    assert "nonce" not in verify_with_jwks(tok["id_token"], core.keyring.jwks())[1]


def test_authorization_code_is_single_use_and_reuse_revokes_what_it_produced(env, core):
    verifier, out = env.authorize(env.pub)
    tok = env.exchange(env.pub, out["code"], verifier)
    assert core.tokens.verify_access(tok["access_token"])
    e = code_error(env.exchange, env.pub, out["code"], verifier)
    assert e.code == "invalid_grant" and "already used" in str(e)
    with pytest.raises(TokenError) as te:  # the access token's session was revoked
        core.tokens.verify_access(tok["access_token"])
    assert te.value.reason == "session_inactive"
    with pytest.raises(TokenError):
        core.auth.refresh(tok["refresh_token"])
    ev = env.events("auth_code_reuse")
    assert len(ev) == 1 and ev[0]["severity"] == "critical"
    assert core.tokens.verify_access(core.auth.login("acme", "alice", STRONG).tokens.access_token)  # the user's own login is unaffected


def test_wrong_verifier_burns_the_code(env):
    verifier, out = env.authorize(env.pub)
    other, _ = pkce_pair()
    assert code_error(env.exchange, env.pub, out["code"], other).code == "invalid_grant"
    assert "already used" in str(code_error(env.exchange, env.pub, out["code"], verifier))


def test_pkce_downgrade_attacker_cannot_use_the_challenge_itself_as_verifier(env):
    verifier, out = env.authorize(env.pub)
    challenge = pkce_challenge(verifier)
    assert code_error(env.exchange, env.pub, out["code"], challenge).code == "invalid_grant"  # plain-style attempt


@pytest.mark.parametrize("verifier", ["", "a" * 42, "a" * 129, "a" * 43 + "!", "a" * 43 + " ", "é" * 43, None, 5, ["a" * 43]])
def test_malformed_code_verifier_is_rejected_before_touching_the_code(env, verifier, core):
    v, out = env.authorize(env.pub)
    e = code_error(env.o.token, {"grant_type": "authorization_code", "code": out["code"], "redirect_uri": CB, "code_verifier": verifier},
                   client_id=env.pub["client_id"])
    assert e.code == "invalid_request"
    assert core.db.one("SELECT used_at FROM auth_codes")["used_at"] is None  # a malformed request does not burn a valid code
    assert env.exchange(env.pub, out["code"], v)["access_token"]


def test_redirect_uri_at_exchange_must_equal_the_one_in_the_authorization_request(env):
    verifier, out = env.authorize(env.conf, redirect_uri=CB)
    assert code_error(env.exchange, env.conf, out["code"], verifier, redirect_uri="https://app.test/cb2").code == "invalid_grant"
    assert code_error(env.exchange, env.conf, out["code"], verifier, redirect_uri="https://evil.test/cb").code == "invalid_grant"


def test_expired_code_is_rejected(env, clock, core):
    verifier, out = env.authorize(env.pub)
    clock.advance(core.settings.auth_code_ttl)
    assert "expired" in str(code_error(env.exchange, env.pub, out["code"], verifier))


def test_code_is_bound_to_the_client_that_requested_it(env, core, world):
    verifier, out = env.authorize(env.pub)
    other_pub = env.o.register_client(world.a, "other", kind="public", redirect_uris=[CB], actor="t")
    assert code_error(env.exchange, other_pub, out["code"], verifier).code == "invalid_grant"
    assert code_error(env.exchange, env.conf, out["code"], verifier).code == "invalid_grant"
    assert env.exchange(env.pub, out["code"], verifier)["access_token"]  # the rightful client still succeeds: confusion did not burn it


def test_client_in_another_tenant_cannot_redeem_a_code(env, core, world):
    verifier, out = env.authorize(env.pub)
    theirs = env.o.register_client(world.b, "theirs", kind="confidential", redirect_uris=[CB], actor="t")
    assert code_error(env.exchange, theirs, out["code"], verifier).code == "invalid_grant"


@pytest.mark.parametrize("mut", [
    lambda c: c[:-1], lambda c: c + "x", lambda c: c.upper(), lambda c: c.split(".")[0], lambda c: "." + c.split(".")[1],
    lambda c: "cod_x." + c.split(".")[1], lambda c: c.replace("cod_", "rt_", 1), lambda c: "", lambda c: "." * 5, lambda c: c * 40,
])
def test_garbled_codes_are_invalid_grant_and_do_not_burn_the_real_one(env, mut):
    verifier, out = env.authorize(env.pub)
    assert code_error(env.exchange, env.pub, mut(out["code"]), verifier).code in ("invalid_grant", "invalid_request")
    assert env.exchange(env.pub, out["code"], verifier)["access_token"]


@pytest.mark.parametrize("params", [
    {}, {"code": 1}, {"code": "c", "redirect_uri": CB}, {"code": "c", "code_verifier": "a" * 43},
    {"code": ["c"], "redirect_uri": CB, "code_verifier": "a" * 43},
])
def test_missing_or_mistyped_parameters(env, params):
    assert code_error(env.o.token, {"grant_type": "authorization_code", **params}, client_id=env.pub["client_id"]).code == "invalid_request"


def test_confidential_client_authentication(env):
    verifier, out = env.authorize(env.conf)
    for secret in (None, "", "wrong", env.conf["client_secret"] + "x", env.conf["client_secret"][:-1], 5):
        e = code_error(env.exchange, env.conf, out["code"], verifier, secret=secret)
        assert e.code == "invalid_client" and e.status == 401
    assert env.exchange(env.conf, out["code"], verifier)["access_token"]  # failed authentication did not burn the code


def test_public_client_must_not_present_a_secret_and_unknown_clients_are_invalid_client(env):
    verifier, out = env.authorize(env.pub)
    assert code_error(env.exchange, env.pub, out["code"], verifier, secret="anything").code == "invalid_client"
    ghost = {"client_id": "cli_ghost"}
    assert code_error(env.exchange, ghost, out["code"], verifier).code == "invalid_client"
    assert code_error(env.o.token, {"grant_type": "authorization_code", "code": out["code"], "redirect_uri": CB, "code_verifier": verifier}).code == "invalid_client"


def test_unknown_client_and_wrong_secret_do_the_same_keyed_work(env, core, monkeypatch):
    """Constant-work check: the response path for an unknown client and for a wrong secret computes the same MACs."""
    import identity_core.authn.oauth as mod

    calls: list[str] = []
    real, real_eq = core.vault.mac, mod.consteq

    def spy(purpose, value):
        calls.append(purpose)
        return real(purpose, value)

    monkeypatch.setattr(core.vault, "mac", spy)
    monkeypatch.setattr(mod, "consteq", lambda a, b: (calls.append("consteq"), real_eq(a, b))[1])
    verifier, _ = pkce_pair()
    params = {"grant_type": "authorization_code", "code": "cod_x.y", "redirect_uri": CB, "code_verifier": verifier}
    for cid, sec in (("cli_ghost", "s"), (env.conf["client_id"], "wrong")):
        calls.clear()
        code_error(core.oauth.token, params, client_id=cid, client_secret=sec)
        assert calls == ["auth-code", "client-secret", "consteq"], (cid, calls)


def test_secret_comparison_goes_through_the_constant_time_helper(env, monkeypatch):
    import identity_core.authn.oauth as mod

    seen = []
    real = mod.consteq
    monkeypatch.setattr(mod, "consteq", lambda a, b: (seen.append(1), real(a, b))[1])
    verifier, out = env.authorize(env.conf)
    env.exchange(env.conf, out["code"], verifier)
    assert len(seen) >= 3  # client secret, code MAC, PKCE challenge


def test_disabled_client_and_suspended_org_stop_exchange_but_issued_tokens_follow_documented_rules(env, core):
    verifier, out = env.authorize(env.pub)
    env.o.set_client_state(env.world.a, env.pub["client_id"], "disabled", actor="t")
    assert code_error(env.exchange, env.pub, out["code"], verifier).code == "invalid_client"
    env.o.set_client_state(env.world.a, env.pub["client_id"], "active", actor="t")
    core.orgs.set_state(env.world.a, "suspended")
    assert code_error(env.exchange, env.pub, out["code"], verifier).code == "invalid_client"


def test_authorizing_session_or_user_going_away_before_exchange_fails_the_exchange(env, core):
    verifier, out = env.authorize(env.pub)
    core.auth.logout(env.who.session_id)
    assert code_error(env.exchange, env.pub, out["code"], verifier).code == "invalid_grant"
    who2 = env.login("acme", "alice")
    verifier, out = env.authorize(env.pub, who=who2)
    core.principals.transition(env.world.a, env.alice["id"], "suspended", actor="t")
    assert code_error(env.exchange, env.pub, out["code"], verifier).code == "invalid_grant"


def test_concurrent_redemption_of_one_code_yields_exactly_one_token_set(env, core):
    verifier, out = env.authorize(env.pub)
    results: list = []

    def go():
        try:
            results.append(env.exchange(env.pub, out["code"], verifier))
        except OAuthError as e:
            results.append(e.code)

    th = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in th]
    [t.join() for t in th]
    wins = [r for r in results if isinstance(r, dict)]
    assert len(wins) == 1 and results.count("invalid_grant") == 7
    # once the replay was seen the winner's session is revoked as well (RFC 6749 4.1.2); at minimum no unrevoked duplicate exists
    live = core.db.all("SELECT 1 FROM sessions WHERE user_agent LIKE 'oauth:%' AND state='active'")
    assert len(live) <= 1


def test_mfa_methods_carry_into_the_id_token_amr(env, core, world):
    info = core.mfa.begin_enrollment(world.a, env.alice["id"])
    secret = base64.b32decode(info["secret"] + "=" * (-len(info["secret"]) % 8))
    core.mfa.confirm_enrollment(world.a, env.alice["id"], totp_now(secret, core.clock.now()))
    core.clock.advance(31)
    r = core.auth.login("acme", "alice", STRONG)
    done = core.auth.complete_mfa(r.mfa_token, code=totp_now(secret, core.clock.now()))
    who = core.tokens.verify_access(done.tokens.access_token)
    verifier, auth = env.authorize(env.pub, who=who)
    tok = env.exchange(env.pub, auth["code"], verifier)
    claims = verify_with_jwks(tok["id_token"], core.keyring.jwks())[1]
    assert claims["amr"] == ["pwd", "otp"] and core.tokens.verify_access(tok["access_token"]).mfa


def test_basic_and_body_client_ids_must_agree(env):
    verifier, out = env.authorize(env.pub)
    params = {"grant_type": "authorization_code", "code": out["code"], "redirect_uri": CB, "code_verifier": verifier,
              "client_id": env.conf["client_id"]}
    assert code_error(env.o.token, params, client_id=env.pub["client_id"]).code == "invalid_request"
    params["client_id"] = env.pub["client_id"]
    assert env.o.token(params, client_id=env.pub["client_id"])["access_token"]


# ================================================================== refresh grant
def test_refresh_grant_rotates_and_old_token_reuse_kills_the_family(env, core):
    client, _, tok = env.full_flow(env.conf)
    r1 = env.o.token({"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]}, client_id=client["client_id"], client_secret=client["client_secret"])
    assert r1["refresh_token"] != tok["refresh_token"] and core.tokens.verify_access(r1["access_token"]).claims["client_id"] == client["client_id"]
    assert r1["scope"] == tok["scope"]
    e = code_error(env.o.token, {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]}, client_id=client["client_id"], client_secret=client["client_secret"])
    assert e.code == "invalid_grant"
    e = code_error(env.o.token, {"grant_type": "refresh_token", "refresh_token": r1["refresh_token"]}, client_id=client["client_id"], client_secret=client["client_secret"])
    assert e.code == "invalid_grant"  # the family was revoked by the replay
    assert env.events("refresh_reuse")


def test_refresh_token_is_bound_to_its_client(env, core, world):
    _, _, tok = env.full_flow(env.pub)
    other = env.o.register_client(world.a, "other", kind="public", redirect_uris=[CB], actor="t")
    assert code_error(env.o.token, {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]}, client_id=other["client_id"]).code == "invalid_grant"
    assert code_error(env.o.token, {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]}, client_id=env.conf["client_id"],
                      client_secret=env.conf["client_secret"]).code == "invalid_grant"


def test_refresh_grant_requires_client_authentication_and_a_string_token(env):
    client, _, tok = env.full_flow(env.conf)
    base = {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]}
    assert code_error(env.o.token, base, client_id=client["client_id"], client_secret="wrong").code == "invalid_client"
    assert code_error(env.o.token, base, client_id=client["client_id"]).code == "invalid_client"
    assert code_error(env.o.token, {"grant_type": "refresh_token"}, client_id=client["client_id"], client_secret=client["client_secret"]).code == "invalid_request"
    assert code_error(env.o.token, {"grant_type": "refresh_token", "refresh_token": ["x"]}, client_id=client["client_id"], client_secret=client["client_secret"]).code == "invalid_request"
    assert env.o.token(base, client_id=client["client_id"], client_secret=client["client_secret"])["access_token"]  # failures did not consume it


def test_refresh_after_logout_user_suspension_or_expiry_is_invalid_grant(env, core, clock):
    for how in ("logout", "suspend", "expire"):
        who = env.login("acme", "alice")
        verifier, out = env.authorize(env.pub, who=who)
        tok = env.exchange(env.pub, out["code"], verifier)
        if how == "logout":
            core.auth.logout(core.tokens.verify_access(tok["access_token"]).session_id)
        elif how == "suspend":
            core.principals.transition(env.world.a, env.alice["id"], "suspended", actor="t")
        else:
            clock.advance(core.settings.session_absolute + 1)
        assert code_error(env.o.token, {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]}, client_id=env.pub["client_id"]).code == "invalid_grant"
        if how == "suspend":
            core.principals.transition(env.world.a, env.alice["id"], "active", actor="t")
            env.who = env.login("acme", "alice")


# ================================================================== client credentials
def test_client_credentials_grant(env, core, world):
    svc, secret = core.principals.create_service(world.a, "robot")
    tok = env.o.token({"grant_type": "client_credentials", "scope": "api read"}, client_id=svc["id"], client_secret=secret)
    assert set(tok) == {"access_token", "token_type", "expires_in", "scope"} and tok["scope"] == "api read"
    v = core.tokens.verify_access(tok["access_token"], required_scope="api")
    assert v.kind == "service" and v.principal_id == svc["id"] and v.session_id is None and v.amr == ("client_secret",)
    assert core.tokens.verify_access(tok["access_token"]).claims["client_id"] == svc["id"]


def test_client_credentials_failures_are_uniform_and_lockout_applies(env, core, world):
    svc, secret = core.principals.create_service(world.a, "robot")
    errs = set()
    for cid, sec in ((svc["id"], "sec_x.y"), ("svc_ghost", secret), (svc["id"], None), (None, secret), (env.alice["id"], secret), (svc["id"], 5)):
        e = code_error(env.o.token, {"grant_type": "client_credentials"}, client_id=cid, client_secret=sec)
        errs.add((e.code, e.status))
    assert errs == {("invalid_client", 401)}
    for _ in range(core.settings.lockout_max_failures + 2):
        try:
            env.o.token({"grant_type": "client_credentials"}, client_id=svc["id"], client_secret="sec_x.y")
        except OAuthError:
            pass
    e = code_error(env.o.token, {"grant_type": "client_credentials"}, client_id=svc["id"], client_secret=secret)
    assert e.status == 429 and e.code == "invalid_client"


def test_inactive_service_cannot_obtain_tokens_and_old_tokens_die(env, core, world):
    svc, secret = core.principals.create_service(world.a, "robot")
    tok = env.o.token({"grant_type": "client_credentials"}, client_id=svc["id"], client_secret=secret)
    core.principals.transition(world.a, svc["id"], "suspended", actor="t")
    assert code_error(env.o.token, {"grant_type": "client_credentials"}, client_id=svc["id"], client_secret=secret).code == "unauthorized_client"
    with pytest.raises(TokenError):
        core.tokens.verify_access(tok["access_token"])


def test_service_secret_rotation_through_the_token_endpoint(env, core, world):
    svc, s1 = core.principals.create_service(world.a, "robot")
    s2 = core.principals.add_service_secret(world.a, svc["id"], actor="t")
    for s in (s1, s2):
        assert env.o.token({"grant_type": "client_credentials"}, client_id=svc["id"], client_secret=s)["access_token"]
    core.principals.revoke_service_secret(world.a, svc["id"], s1.split(".")[0], actor="t")
    assert code_error(env.o.token, {"grant_type": "client_credentials"}, client_id=svc["id"], client_secret=s1).code == "invalid_client"
    assert env.o.token({"grant_type": "client_credentials"}, client_id=svc["id"], client_secret=s2)["access_token"]


def test_client_credentials_scope_is_validated(env, core, world):
    svc, secret = core.principals.create_service(world.a, "robot")
    assert code_error(env.o.token, {"grant_type": "client_credentials", "scope": "Bad Scope"}, client_id=svc["id"], client_secret=secret).code == "invalid_scope"


@pytest.mark.parametrize("grant", ["password", "implicit", "urn:ietf:params:oauth:grant-type:device_code", "", None, 5, ["authorization_code"], "AUTHORIZATION_CODE"])
def test_unsupported_grant_types(env, grant):
    assert code_error(env.o.token, {"grant_type": grant}, client_id=env.pub["client_id"]).code == "unsupported_grant_type"


@pytest.mark.parametrize("params", [None, [], "x", 5, b"x"])
def test_non_object_token_requests(env, params):
    assert code_error(env.o.token, params).code == "invalid_request"  # type: ignore[arg-type]


# ================================================================== discovery, JWKS, UserInfo
def test_discovery_document_matches_what_is_implemented(env, core):
    d = env.o.discovery()
    assert d["issuer"] == core.settings.issuer == "http://idp.test"
    for k in ("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "revocation_endpoint", "introspection_endpoint"):
        assert d[k].startswith("http://idp.test/") and "//" not in d[k][len("http://"):]
    assert d["response_types_supported"] == ["code"] and d["code_challenge_methods_supported"] == ["S256"]
    assert d["subject_types_supported"] == ["public"] and d["authorization_response_iss_parameter_supported"] is True
    assert core.settings.signing_alg in d["id_token_signing_alg_values_supported"] and "none" not in d["id_token_signing_alg_values_supported"]
    assert not {a for a in d["id_token_signing_alg_values_supported"] if a.startswith("HS")}
    for g in d["grant_types_supported"]:  # every advertised grant is actually routed
        assert code_error(env.o.token, {"grant_type": g}, client_id=env.pub["client_id"]).code != "unsupported_grant_type"
    for g in ("password", "implicit"):
        assert g not in d["grant_types_supported"]
    for s in d["scopes_supported"]:
        parse_scope(s)


def test_discovery_base_url_override_and_trailing_slash(env):
    d = env.o.discovery("https://id.example.com/")
    assert d["token_endpoint"] == "https://id.example.com/v1/oauth/token" and d["issuer"] == "http://idp.test"


def test_jwks_verifies_id_tokens_through_rotation_and_drops_a_revoked_key(env, core, clock):
    _, out, tok1 = env.full_flow(env.pub)
    old_kid = verify_with_jwks(tok1["id_token"], core.keyring.jwks())[0]["kid"]
    core.keyring.rotate()
    _, _, tok2 = env.full_flow(env.pub, who=env.login("acme", "alice"))
    jwks = core.keyring.jwks()
    assert {k["kid"] for k in jwks["keys"]} >= {old_kid}
    assert verify_with_jwks(tok1["id_token"], jwks)[0]["kid"] == old_kid != verify_with_jwks(tok2["id_token"], jwks)[0]["kid"]
    assert all("d" not in k and k["use"] == "sig" for k in jwks["keys"])
    core.keyring.revoke(old_kid)
    assert old_kid not in {k["kid"] for k in core.keyring.jwks()["keys"]}


def test_userinfo_is_scope_gated(env, core):
    _, _, tok = env.full_flow(env.pub, scope="openid")
    assert env.o.userinfo(core.tokens.verify_access(tok["access_token"])) == {"sub": env.alice["id"]}
    _, _, tok = env.full_flow(env.pub, scope="openid profile", who=env.login("acme", "alice"))
    info = env.o.userinfo(core.tokens.verify_access(tok["access_token"]))
    assert info["preferred_username"] == "alice" and "email" not in info
    _, _, tok = env.full_flow(env.pub, scope="profile", who=env.login("acme", "alice"))
    e = code_error(env.o.userinfo, core.tokens.verify_access(tok["access_token"]))
    assert e.code == "insufficient_scope" and e.status == 403


def test_userinfo_email_claim_only_with_email_scope(env, core, world):
    u = core.principals.create_user(world.a, "bob", password=STRONG, email="bob@acme.test")
    who = env.login("acme", "bob")
    _, _, tok = env.full_flow(env.pub, who=who, scope="openid email")
    info = env.o.userinfo(core.tokens.verify_access(tok["access_token"]))
    assert info == {"sub": u["id"], "email": "bob@acme.test"}


# ================================================================== token confusion and algorithm attacks
def test_id_token_is_not_accepted_as_an_access_token_and_vice_versa(env, core):
    _, _, tok = env.full_flow(env.pub)
    with pytest.raises(TokenError) as e:
        core.tokens.verify_access(tok["id_token"])
    assert e.value.reason == "wrong_token_type"
    with pytest.raises(TokenError):
        core.tokens.verify_signed(tok["access_token"], typ="JWT")
    # an access token fails the relying party audience check for an id token
    claims = verify_with_jwks(tok["access_token"], core.keyring.jwks())[1]
    assert claims["aud"] != env.pub["client_id"]


def test_refresh_token_is_opaque_and_not_a_bearer_access_token(env, core):
    _, _, tok = env.full_flow(env.pub)
    with pytest.raises(TokenError):
        core.tokens.verify_access(tok["refresh_token"])
    assert tok["refresh_token"].count(".") == 1


def test_token_issued_for_one_client_cannot_be_traded_at_another(env, core, world):
    """Substitution: a refresh token minted for client A, presented by client B with B's valid credentials."""
    _, _, tok = env.full_flow(env.conf)
    b = env.o.register_client(world.a, "b", kind="confidential", redirect_uris=[CB], actor="t")
    e = code_error(env.o.token, {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]}, client_id=b["client_id"], client_secret=b["client_secret"])
    assert e.code == "invalid_grant"
    # and the legitimate owner is unaffected by the failed attempt
    assert env.o.token({"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]}, client_id=env.conf["client_id"], client_secret=env.conf["client_secret"])["access_token"]


def _forge(header: dict, payload: dict, sig: bytes = b"") -> str:
    enc = lambda o: b64u(json.dumps(o, separators=(",", ":")).encode())  # noqa: E731
    return f"{enc(header)}.{enc(payload)}.{b64u(sig)}"


def test_forged_id_tokens_fail_signature_stage_whatever_the_header_claims(env, core):
    _, _, tok = env.full_flow(env.pub)
    kid = verify_with_jwks(tok["id_token"], core.keyring.jwks())[0]["kid"]
    claims = verify_with_jwks(tok["id_token"], core.keyring.jwks())[1]
    jwk = next(k for k in core.keyring.jwks()["keys"] if k["kid"] == kid)
    attempts = [
        _forge({"alg": "none", "typ": "JWT", "kid": kid}, claims),
        _forge({"alg": "NONE", "typ": "JWT", "kid": kid}, claims),
        _forge({"alg": "HS256", "typ": "JWT", "kid": kid}, claims, b"x" * 32),
        _forge({"alg": "HS256", "typ": "JWT", "kid": kid}, claims, __import__("hmac").new(json.dumps(jwk).encode(), b"x", "sha256").digest()),
        _forge({"alg": "RS256", "typ": "JWT", "kid": kid}, claims, b"x" * 256),
        _forge({"alg": "EdDSA", "typ": "JWT", "kid": kid}, claims, b"x" * 64),
        _forge({"alg": "ES256", "typ": "JWT", "kid": kid, "jku": "https://evil.test/jwks"}, claims, b"x" * 64),
        _forge({"alg": "ES256", "typ": "JWT", "kid": kid, "jwk": jwk}, claims, b"x" * 64),
        _forge({"alg": "ES256", "typ": "JWT"}, claims, b"x" * 64),
        _forge({"alg": "ES256", "typ": "JWT", "kid": "nope"}, claims, b"x" * 64),
        tok["id_token"].rsplit(".", 1)[0] + "." + b64u(b"\x00" * 64),
        tok["id_token"] + "AA",
    ]
    for t in attempts:
        with pytest.raises(TokenError):
            core.tokens.verify_signed(t, typ="JWT")
    # tampering with a claim invalidates the signature
    h, p, s = tok["id_token"].split(".")
    forged = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    forged["sub"] = "usr_attacker"
    with pytest.raises(TokenError) as e:
        core.tokens.verify_signed(f"{h}.{b64u(json.dumps(forged).encode())}.{s}", typ="JWT")
    assert e.value.reason == "bad_signature"


def test_at_hash_binds_the_id_token_to_its_access_token(env, core):
    _, _, a = env.full_flow(env.pub)
    _, _, b = env.full_flow(env.pub, who=env.login("acme", "alice"))
    jwks = core.keyring.jwks()
    with pytest.raises(AssertionError):  # splicing b's access token next to a's id token is detectable
        check_id_token(a["id_token"], jwks, issuer="http://idp.test", client_id=env.pub["client_id"], nonce=None, now=core.clock.now(), access_token=b["access_token"])


def test_nonce_replay_is_detectable_by_the_relying_party(env, core):
    _, _, tok = env.full_flow(env.pub, nonce="nonce-A")
    with pytest.raises(AssertionError):
        check_id_token(tok["id_token"], core.keyring.jwks(), issuer="http://idp.test", client_id=env.pub["client_id"], nonce="nonce-B", now=core.clock.now())


def test_audience_confusion_id_token_for_one_client_fails_another_clients_check(env, core):
    _, _, tok = env.full_flow(env.pub)
    with pytest.raises(AssertionError):
        check_id_token(tok["id_token"], core.keyring.jwks(), issuer="http://idp.test", client_id=env.conf["client_id"], nonce=None, now=core.clock.now())


def test_error_responses_never_leak_internals(env):
    verifier, out = env.authorize(env.pub)
    errs = [code_error(env.exchange, env.pub, "cod_x.y", verifier), code_error(env.exchange, env.pub, out["code"], "a" * 43)]
    for e in errs:
        assert e.code == "invalid_grant" and "Traceback" not in str(e) and "sqlite" not in str(e).lower() and out["code"] not in str(e)
    assert {e.status for e in errs} == {400}


# ================================================================== revocation, introspection, listing
def test_client_listing_is_org_scoped_and_secret_free(env, core, world):
    other = env.o.register_client(world.b, "theirs", kind="confidential", redirect_uris=[CB], actor="t")
    mine = env.o.list_clients(world.a)
    assert {c["client_id"] for c in mine} == {env.pub["client_id"], env.conf["client_id"]}
    assert other["client_id"] not in str(mine) and env.conf["client_secret"] not in str(mine) and "secret_mac" not in str(mine)
    assert [c["client_id"] for c in env.o.list_clients(world.b)] == [other["client_id"]]


def test_revoking_a_refresh_token_ends_the_grant_and_its_access_token(env, core):
    client, _, tok = env.full_flow(env.conf)
    env.o.revoke(tok["refresh_token"], client_id=client["client_id"], client_secret=client["client_secret"])
    assert code_error(env.o.token, {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]}, client_id=client["client_id"],
                      client_secret=client["client_secret"]).code == "invalid_grant"
    with pytest.raises(TokenError):
        core.tokens.verify_access(tok["access_token"])


def test_revoking_an_access_token_and_silent_noops(env, core, world):
    client, _, tok = env.full_flow(env.conf)
    other = env.o.register_client(world.a, "other", kind="confidential", redirect_uris=[CB], actor="t")
    for victim_token in (tok["access_token"], tok["refresh_token"]):
        env.o.revoke(victim_token, client_id=other["client_id"], client_secret=other["client_secret"])  # not its token: nothing happens
    assert core.tokens.verify_access(tok["access_token"]) and core.auth.refresh(tok["refresh_token"], client_id=client["client_id"])
    for junk in ("garbage", "", None, 5, tok["access_token"][:-3], "rt_x.y"):
        env.o.revoke(junk, client_id=client["client_id"], client_secret=client["client_secret"])  # RFC 7009: still 200
    _, _, tok2 = env.full_flow(env.conf, who=env.login("acme", "alice"))
    env.o.revoke(tok2["access_token"], client_id=client["client_id"], client_secret=client["client_secret"])
    with pytest.raises(TokenError) as e:
        core.tokens.verify_access(tok2["access_token"])
    assert e.value.reason == "revoked"


def test_revocation_requires_client_authentication(env):
    client, _, tok = env.full_flow(env.conf)
    for cid, sec in ((client["client_id"], None), (client["client_id"], "wrong"), ("cli_ghost", "x"), (None, None)):
        assert code_error(env.o.revoke, tok["refresh_token"], client_id=cid, client_secret=sec).code == "invalid_client"


def test_introspection_is_for_confidential_clients_within_their_org(env, core, world):
    client, _, tok = env.full_flow(env.conf)
    out = env.o.introspect(tok["access_token"], client_id=client["client_id"], client_secret=client["client_secret"])
    assert out["active"] is True and out["sub"] == env.alice["id"] and out["client_id"] == client["client_id"] and "te" not in out
    assert env.o.introspect("garbage", client_id=client["client_id"], client_secret=client["client_secret"]) == {"active": False}
    assert code_error(env.o.introspect, tok["access_token"], client_id=env.pub["client_id"]).code == "invalid_client"  # public clients may not
    assert code_error(env.o.introspect, tok["access_token"], client_id=client["client_id"], client_secret="bad").code == "invalid_client"
    theirs = env.o.register_client(world.b, "theirs", kind="confidential", redirect_uris=[CB], actor="t")
    assert env.o.introspect(tok["access_token"], client_id=theirs["client_id"], client_secret=theirs["client_secret"]) == {"active": False}
    core.auth.logout(core.tokens.verify_access(tok["access_token"]).session_id)
    assert env.o.introspect(tok["access_token"], client_id=client["client_id"], client_secret=client["client_secret"]) == {"active": False}

"""Property-based fuzzing of every parser and trust boundary. The invariants are always the same: hostile input is rejected with
the documented error type, never with an unexpected exception, never with a 5xx, and never leaks internals.

The example budget is set by IDENTITY_FUZZ_EXAMPLES (default 150 per property); `tools/fuzz.sh` runs a much larger budget."""

from __future__ import annotations

import base64
import io
import json
import os
import re

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from identity_core.admin.provisioning import USER_FILTERS, ScimError, parse_filter
from identity_core.authn.oauth import _redirect_ok, parse_scope
from identity_core.clock import FakeClock
from identity_core.core import Core
from identity_core.crypto import jws
from identity_core.errors import IdentityError, TokenError
from identity_core.server.app import App
from identity_core.server.framework import JsonLogger, Request
from identity_core.util import loads_strict
from identity_core.vault import KeyVault
from tests.conftest import STRONG, make_settings
from tests.support.http import Client

N = int(os.environ.get("IDENTITY_FUZZ_EXAMPLES", "150"))
FUZZ = settings(max_examples=N, deadline=None, suppress_health_check=list(HealthCheck))
OP = "o" * 40
ROUTES_LOADED = None


@pytest.fixture(scope="module")
def world():
    clock = FakeClock()
    core = Core.open(make_settings(operator_token=OP, rate_limit_per_minute=10**9, auth_rate_limit_per_minute=10**9), vault=KeyVault.generate(), clock=clock)
    app = App(core, logger=JsonLogger(io.StringIO(), level="error", clock=clock.now))
    c = Client(app)
    org = c.request("POST", "/v1/operator/orgs", json_body={"slug": "acme", "name": "Acme", "admin": {"username": "root", "password": STRONG}}, token=OP).json["organization"]["id"]
    tok = c.post("/v1/auth/login", {"org": "acme", "username": "root", "password": STRONG}).json["access_token"]
    scim = core.scim.create_token(org, "fuzz", actor="t")["token"]
    c.post(f"/v1/orgs/{org}/oauth/clients", {"name": "web", "kind": "public", "redirect_uris": ["https://app.test/cb"], "scopes": ["openid"]}, token=tok)
    yield core, app, c, org, tok, scim
    core.close()


def _no_leak(text: str) -> None:
    assert "Traceback" not in text and "sqlite" not in text.lower() and "/home/" not in text and "File \"" not in text


# ------------------------------------------------------------------ tokens
@FUZZ
@given(st.text(max_size=400))
def test_arbitrary_strings_as_tokens_only_raise_token_error(world, s):
    core = world[0]
    with pytest.raises(TokenError):
        core.tokens.verify_access(s)


@FUZZ
@given(st.binary(max_size=300))
def test_arbitrary_bytes_as_the_bearer_header_never_crash(world, b):
    _, _, c, org, _, _ = world
    r = c.request("GET", f"/v1/orgs/{org}/users", headers={"Authorization": "Bearer " + b.decode("latin-1")})
    assert r.status in (400, 401), r.text


@FUZZ
@given(st.data())
def test_mutated_valid_tokens_are_always_rejected(world, data):
    core, _, c, _, tok, _ = world
    parts = tok.split(".")
    which = data.draw(st.integers(0, 2))
    raw = bytearray(base64.urlsafe_b64decode(parts[which] + "=" * (-len(parts[which]) % 4)))
    pos = data.draw(st.integers(0, len(raw) - 1))
    flip = data.draw(st.integers(1, 255))
    raw[pos] ^= flip
    parts[which] = base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")
    with pytest.raises(TokenError):
        core.tokens.verify_access(".".join(parts))


@FUZZ
@given(st.sampled_from(["none", "None", "NONE", "HS256", "HS512", "RS256", "ES384", "PS256", "EdDSA", "es256", "", "ES256 "]), st.booleans(), st.sampled_from(["", "x", "AAAA"]))
def test_algorithm_confusion_headers_are_rejected(world, alg, keep_sig, sig):
    core, _, _, _, tok, _ = world
    h, p, s = tok.split(".")
    header = json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))
    header["alg"] = alg
    new_h = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")
    forged = f"{new_h}.{p}.{s if keep_sig else sig}"
    if alg == "ES256" and keep_sig:
        pytest.skip("identical to the genuine header")
    with pytest.raises(TokenError):
        core.tokens.verify_access(forged)


@FUZZ
@given(st.dictionaries(st.text(max_size=10), st.one_of(st.none(), st.booleans(), st.integers(), st.floats(allow_nan=True), st.text(max_size=20), st.lists(st.integers(), max_size=3)), max_size=8))
def test_arbitrary_header_objects_never_crash_the_parser(world, header):
    try:
        h = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")
    except ValueError:
        return
    token = f"{h}.e30.AAAA"
    try:
        jws.parse(token, allowed_algs=jws.SIGN_ALGS)
    except TokenError:
        pass


@FUZZ
@given(st.text(max_size=300))
def test_id_token_validator_only_raises_federation_error(world, s):
    from identity_core.authn.federation import FederationError, validate_id_token

    cfg = {"issuer": "https://idp.example", "client_id": "c", "allowed_algs": ["ES256", "RS256"]}
    with pytest.raises(FederationError):
        validate_id_token(s, cfg=cfg, keys=[], nonce="n", now=0.0, leeway=5.0)


# ------------------------------------------------------------------ parsers
@FUZZ
@given(st.binary(max_size=500))
def test_strict_json_loader_raises_only_value_errors(b):
    try:
        loads_strict(b)
    except (ValueError, UnicodeDecodeError, RecursionError):
        pass


@FUZZ
@given(st.recursive(st.one_of(st.none(), st.booleans(), st.integers(), st.text(max_size=8)), lambda ch: st.one_of(st.lists(ch, max_size=4), st.dictionaries(st.text(max_size=5), ch, max_size=4)), max_leaves=60))
def test_json_documents_round_trip_or_are_refused(doc):
    text = json.dumps(doc)
    try:
        assert loads_strict(text) == doc
    except ValueError:
        pass  # refused for depth or duplicate keys is fine; silently different is not


@FUZZ
@given(st.text(max_size=200))
def test_scim_filter_parser_never_puts_user_text_in_sql(s):
    try:
        sql, params = parse_filter(s, USER_FILTERS)
    except ScimError:
        return
    assert re.fullmatch(r"[A-Za-z0-9_.() ?,<>=!%|]*", sql) or sql == "", sql
    assert sql.count("?") == len(params)


@FUZZ
@given(st.text(max_size=300))
def test_scim_filters_over_http_never_5xx(world, s):
    _, _, c, _, _, scim = world
    r = c.request("GET", "/scim/v2/Users?" + _q("filter", s), token=scim)
    assert r.status in (200, 400), r.text
    _no_leak(r.text)


def _q(k: str, v: str) -> str:
    from urllib.parse import urlencode

    return urlencode({k: v})


@FUZZ
@given(st.text(max_size=3000))
def test_redirect_uri_check_is_total_and_refuses_control_characters(uri):
    r = _redirect_ok(uri)
    if r:
        assert uri.isascii() and all(0x21 <= ord(c) <= 0x7E for c in uri) and "#" not in uri


@FUZZ
@given(st.one_of(st.none(), st.text(max_size=300), st.integers(), st.lists(st.text(max_size=5), max_size=5)))
def test_scope_parser_is_total(s):
    try:
        out = parse_scope(s)
    except IdentityError:
        return
    assert all(isinstance(x, str) and x and " " not in x for x in out) and len(out) == len(set(out))


# ------------------------------------------------------------------ the HTTP surface
METHODS = st.sampled_from(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "FOO"])
PATHS = st.one_of(
    st.text(max_size=120).map(lambda t: "/" + t.replace("?", "")),
    st.sampled_from(["/v1/me", "/v1/auth/login", "/v1/oauth/token", "/v1/oauth/authorize", "/scim/v2/Users", "/scim/v2/Groups/x", "/v1/operator/orgs",
                     "/.well-known/jwks.json", "/metrics", "/healthz", "/v1/federation/acme/p/callback", "/v1/federation/a/b/login"]),
)
HEADER_VALUES = st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=126), max_size=80)


@FUZZ
@given(METHODS, PATHS, st.binary(max_size=400), st.sampled_from(["application/json", "application/x-www-form-urlencoded", "text/plain", "application/scim+json", ""]),
       HEADER_VALUES, st.text(max_size=80))
def test_arbitrary_requests_never_produce_a_5xx_or_leak(world, method, path, body, ctype, auth, query):
    _, app, _, _, _, _ = world
    headers = {"content-type": ctype} if ctype else {}
    if auth:
        headers["authorization"] = auth
    req = Request(method, path, {"q": [query]} if query else {}, headers, body, "198.51.100.9", "q=" + query)
    resp = app.handle(req)
    assert resp.status < 500, (method, path, resp.body[:200])
    assert resp.headers.get("X-Content-Type-Options") == "nosniff" and resp.headers.get("X-Request-Id")
    _no_leak(resp.body.decode("utf-8", "replace"))
    if resp.body and resp.content_type == "application/json":
        json.loads(resp.body)


def _json_values():
    return st.recursive(st.one_of(st.none(), st.booleans(), st.integers(-10**12, 10**12), st.floats(allow_nan=False, allow_infinity=False), st.text(max_size=40)),
                        lambda ch: st.one_of(st.lists(ch, max_size=4), st.dictionaries(st.text(max_size=12), ch, max_size=5)), max_leaves=25)


@FUZZ
@given(st.data())
def test_authenticated_json_routes_never_5xx_for_arbitrary_bodies(world, data):
    core, app, c, org, tok, _ = world
    routes = [r for r in app.router.routes if r.auth == "bearer" and r.body == "json" and "{org}" in r.pattern and "{" not in r.pattern.replace("{org}", "").replace("{id}", "").replace("{name}", "").replace("{member}", "")]
    route = data.draw(st.sampled_from(routes))
    body = data.draw(st.one_of(_json_values(), st.dictionaries(st.sampled_from(["name", "username", "password", "email", "subject", "role", "action", "resource", "kind", "payload", "state", "permissions", "document", "queries", "changes", "member_id", "decision", "ref", "parent", "relations", "scope", "delegatee", "actions", "ttl_seconds", "issuer", "client_id", "redirect_uris"]), _json_values(), max_size=6)))
    path = route.pattern.replace("{org}", org).replace("{id}", "x").replace("{name}", "x").replace("{member}", "x")
    resp = c.request(route.method, path, json_body=body, token=tok)
    assert resp.status < 500, (route.method, path, json.dumps(body)[:300], resp.text)
    _no_leak(resp.text)


@FUZZ
@given(st.dictionaries(st.sampled_from(["grant_type", "code", "redirect_uri", "code_verifier", "refresh_token", "client_id", "client_secret", "scope", "token", "username", "password"]), st.text(max_size=60), max_size=6),
       st.one_of(st.none(), st.tuples(st.text(max_size=20), st.text(max_size=20))))
def test_token_endpoint_with_arbitrary_forms_answers_4xx_json(world, form, basic):
    _, _, c, _, _, _ = world
    for path in ("/v1/oauth/token", "/v1/oauth/revoke", "/v1/oauth/introspect"):
        r = c.request("POST", path, form=form, basic=basic)
        assert r.status < 500 and (r.status == 200 or r.json["error"])
        _no_leak(r.text)


@FUZZ
@given(st.dictionaries(st.sampled_from(["client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method", "nonce", "x"]), st.text(max_size=80), max_size=8))
def test_authorize_endpoint_with_arbitrary_queries_never_redirects_to_an_unregistered_uri(world, params):
    from urllib.parse import urlencode

    _, _, c, org, tok, _ = world
    r = c.request("GET", "/v1/oauth/authorize?" + urlencode(params), token=tok)
    assert r.status < 500
    if r.status == 302:
        assert r.headers["Location"].startswith("https://app.test/cb") and params.get("redirect_uri") == "https://app.test/cb"

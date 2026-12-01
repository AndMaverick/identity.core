"""The Python client, against a real server on loopback."""

from __future__ import annotations

import json
import threading

import pytest

from identity_core.authn.totp import totp
from identity_core.client import ApiError, Client, MfaRequired, TransportFailure
from identity_core.core import Core
from identity_core.server.http import IdentityServer
from identity_core.vault import KeyVault
from tests.conftest import STRONG, make_settings

OP = "o" * 40


@pytest.fixture
def server():
    core = Core.open(make_settings(operator_token=OP, host="127.0.0.1", port=0, access_ttl=5, clock_leeway=0, key_overlap=100), vault=KeyVault.generate())
    srv = IdentityServer(core, port=0).start()
    op = Client(srv.url)
    op.request("POST", "/v1/operator/orgs", json_body={"slug": "acme", "name": "Acme", "admin": {"username": "root", "password": STRONG}}, token=OP)
    yield srv, core
    srv.shutdown(grace=1)
    core.close()


@pytest.fixture
def admin(server):
    srv, _ = server
    c = Client(srv.url)
    c.login("acme", "root", STRONG)
    return c


def test_login_me_and_typed_errors(server, admin):
    srv, _ = server
    assert admin.me()["principal"]["username"] == "root" and admin.org_id.startswith("org_")
    bad = Client(srv.url)
    with pytest.raises(ApiError) as e:
        bad.login("acme", "root", "wrong-password-123")
    assert e.value.status == 401 and e.value.code == "invalid_credentials" and e.value.request_id and "wrong-password-123" not in str(e.value)
    with pytest.raises(ApiError) as e:
        Client(srv.url).me()
    assert e.value.status == 401 and e.value.code == "unauthenticated"


def test_crud_authorization_and_pagination_through_the_client(admin):
    g = admin.create_group("readers")
    role = admin.create_role("doc-reader", ["doc.read"])
    bob = admin.create_user("bob", STRONG, email="bob@acme.test")
    assert not admin.allowed("doc.read", "doc:1", subject=bob["id"])
    admin.assign_role(g["id"], role["id"])
    admin.add_group_member(g["id"], bob["id"])
    assert admin.allowed("doc.read", "doc:1", subject=bob["id"])
    for i in range(7):
        admin.create_user(f"user{i}")
    assert len(list(admin.iterate(f"/v1/orgs/{admin.org_id}/users", page_size=3))) == 9
    assert len(admin.users(state="active")) == 2 and len(admin.users(state="pending")) == 7  # accounts without a password wait for an invitation
    admin.set_user_state(bob["id"], "suspended", reason="review")
    assert admin.verify_audit()["ok"] is True and any(e["action"].startswith("principal.") for e in admin.audit())
    with pytest.raises(ApiError) as e:
        admin.create_user("bob", STRONG)
    assert e.value.status == 409


def test_path_segments_are_encoded(admin):
    with pytest.raises(ApiError) as e:
        admin.request("GET", f"/v1/orgs/{admin.org_id}/users/{'..%2f..%2fx'}")
    assert e.value.status in (400, 404)
    with pytest.raises(ApiError) as e:
        admin.set_user_state("usr_x/../../etc", "active")
    assert e.value.status == 404


def test_expired_access_token_is_refreshed_transparently_once(server, admin):
    srv, core = server
    old_refresh, old_access = admin.refresh_token, admin.access_token
    import time  # real clock: wait out the 5 second access lifetime

    time.sleep(5.5)
    assert admin.me()["principal"]["username"] == "root"
    assert admin.access_token != old_access and admin.refresh_token != old_refresh  # rotated, and the new one is kept


def test_a_rejected_refresh_token_is_dropped(server, admin):
    admin.refresh_token = "garbage"
    admin.access_token = "garbage.garbage.garbage"
    with pytest.raises(ApiError):
        admin.me()
    assert admin.access_token is None and admin.refresh_token is None


def test_logout_revokes_the_session(server, admin):
    tok = admin.access_token
    admin.logout()
    assert admin.access_token is None
    with pytest.raises(ApiError) as e:
        Client(server[0].url).request("GET", "/v1/me", token=tok)
    assert e.value.status == 401


def test_mfa_flow(server, admin):
    srv, _ = server
    enrol = admin.request("POST", "/v1/me/mfa/enroll")
    secret = enrol["secret"]
    import base64
    import time

    def b32decode_nopad(text: str) -> bytes:
        return base64.b32decode(text + "=" * (-len(text) % 8))

    admin.request("POST", "/v1/me/mfa/confirm", json_body={"code": totp(b32decode_nopad(secret), time.time())})
    fresh = Client(srv.url)
    with pytest.raises(MfaRequired) as e:
        fresh.login("acme", "root", STRONG)
    assert "totp" in e.value.methods
    with pytest.raises(ApiError):
        fresh.complete_mfa(e.value.mfa_token, code="000000")
    fresh.complete_mfa(e.value.mfa_token, code=totp(b32decode_nopad(secret), time.time() + 30))  # the current step's code was consumed by enrolment: replay is refused
    assert fresh.me()["mfa"] is True


def test_client_credentials(server, admin):
    svc = admin.request("POST", f"/v1/orgs/{admin.org_id}/services", json_body={"name": "bot"})
    t = Client(server[0].url).client_credentials(svc["service"]["id"], svc["client_secret"])
    assert t["token_type"] == "Bearer"
    with pytest.raises(ApiError) as e:
        Client(server[0].url).client_credentials(svc["service"]["id"], "wrong")
    assert e.value.status == 401


def test_discovery_and_jwks_need_no_credentials(server):
    c = Client(server[0].url)
    assert c.discovery()["issuer"] == "http://idp.test" and c.jwks()["keys"]


def test_refuses_to_send_credentials_over_plain_http_to_remote_hosts():
    for url in ("http://id.example.com", "http://10.0.0.5:8443", "ftp://x", "http://user:pw@127.0.0.1", "http://127.0.0.1/?x=1", "notaurl"):
        with pytest.raises(ValueError):
            Client(url)
    Client("http://127.0.0.1:1")
    Client("http://[::1]:1")
    Client("http://localhost:1")
    Client("https://id.example.com")
    Client("http://10.0.0.5", allow_insecure=True)


def test_connection_failures_are_reported_as_transport_failures():
    with pytest.raises(TransportFailure):
        Client("http://127.0.0.1:1", timeout=1).discovery()


def test_redirects_are_never_followed():
    import http.server

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://evil.test/steal")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    httpd = http.server.HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        c = Client(f"http://127.0.0.1:{httpd.server_address[1]}")
        c.access_token = "secret-token"
        with pytest.raises(ApiError) as e:
            c.me()
        assert e.value.code == "redirect_not_followed" and e.value.body == {"location": "http://evil.test/steal"}
    finally:
        httpd.shutdown()


def _stub(responses):
    """A throwaway server that answers with a scripted sequence and records the requests it saw."""
    import http.server

    seen: list[dict] = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append({"path": self.path, "auth": self.headers.get("Authorization")})
            status, headers, body = responses[min(len(seen) - 1, len(responses) - 1)]
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_GET

        def log_message(self, *a):
            pass

    httpd = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, seen


def test_get_is_retried_on_429_and_503_within_budget_but_post_is_not():
    waits: list[float] = []
    ok = json.dumps({"ok": True}).encode()
    httpd, seen = _stub([(429, {"Retry-After": "2"}, b"{}"), (503, {"Retry-After": "1"}, b"{}"), (200, {}, ok)])
    try:
        c = Client(f"http://127.0.0.1:{httpd.server_address[1]}", sleep=waits.append)
        assert c.request("GET", "/x") == {"ok": True} and waits == [2.0, 1.0] and len(seen) == 3
        seen.clear()
        waits.clear()
        with pytest.raises(ApiError) as e:
            c.request("POST", "/x", json_body={})
        assert e.value.status == 429 and e.value.retry_after == 2.0 and len(seen) == 1 and waits == []
    finally:
        httpd.shutdown()


def test_retry_budget_is_bounded_and_absurd_waits_are_not_honoured():
    httpd, seen = _stub([(429, {"Retry-After": "3600"}, b"{}")])
    try:
        c = Client(f"http://127.0.0.1:{httpd.server_address[1]}", sleep=lambda s: pytest.fail("must not sleep"))
        with pytest.raises(ApiError):
            c.request("GET", "/x")
        assert len(seen) == 1
    finally:
        httpd.shutdown()
    waits: list[float] = []
    httpd, seen = _stub([(503, {"Retry-After": "1"}, b"{}")])
    try:
        c = Client(f"http://127.0.0.1:{httpd.server_address[1]}", sleep=waits.append, max_retries=2)
        with pytest.raises(ApiError):
            c.request("GET", "/x")
        assert len(seen) == 3 and waits == [1.0, 1.0]
    finally:
        httpd.shutdown()


def test_oversized_and_non_json_responses_are_handled():
    httpd, _ = _stub([(200, {}, b"not json")])
    try:
        assert Client(f"http://127.0.0.1:{httpd.server_address[1]}").request("GET", "/x") is None
    finally:
        httpd.shutdown()
    httpd, _ = _stub([(500, {}, b"<html>boom</html>")])
    try:
        with pytest.raises(ApiError) as e:
            Client(f"http://127.0.0.1:{httpd.server_address[1]}").request("GET", "/x")
        assert e.value.status == 500 and e.value.code == "http_error"
    finally:
        httpd.shutdown()
    import identity_core.client as mod

    old = mod.MAX_RESPONSE_BYTES
    mod.MAX_RESPONSE_BYTES = 10
    httpd, _ = _stub([(200, {}, b"x" * 100)])
    try:
        with pytest.raises(TransportFailure, match="too large"):
            Client(f"http://127.0.0.1:{httpd.server_address[1]}").request("GET", "/x")
    finally:
        mod.MAX_RESPONSE_BYTES = old
        httpd.shutdown()


def test_no_organization_is_an_error_not_a_guess():
    with pytest.raises(ValueError):
        Client("http://127.0.0.1:1").users()
    with pytest.raises(ValueError):
        Client("http://127.0.0.1:1").request("GET", "no-slash")

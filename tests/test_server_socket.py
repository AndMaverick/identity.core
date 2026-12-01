"""The socket layer, over real loopback connections: size limits, malformed framing, slow clients, keep-alive, load shedding,
graceful shutdown, forwarded-address trust."""

from __future__ import annotations

import http.client
import json
import socket
import threading
import time

import pytest

from identity_core.core import Core
from identity_core.server.http import IdentityServer
from identity_core.vault import KeyVault
from tests.conftest import STRONG, make_settings

OP = "o" * 40


@pytest.fixture
def make_server():
    started: list[tuple[IdentityServer, Core]] = []

    def build(**kw):
        core = Core.open(make_settings(operator_token=OP, host="127.0.0.1", port=0, **kw), vault=KeyVault.generate())
        srv = IdentityServer(core, port=0, max_connections=kw.pop("max_connections", 128)).start()
        started.append((srv, core))
        return srv

    yield build
    for srv, core in started:
        srv.shutdown(grace=1)
        core.close()


def conn(srv: IdentityServer, timeout: float = 5.0) -> http.client.HTTPConnection:
    return http.client.HTTPConnection(*srv.address, timeout=timeout)


def raw(srv: IdentityServer, data: bytes, timeout: float = 3.0) -> bytes:
    with socket.create_connection(srv.address, timeout=timeout) as s:
        s.sendall(data)
        out = b""
        try:
            while chunk := s.recv(65536):
                out += chunk
        except TimeoutError:
            pass
        return out


def status_of(resp: bytes) -> int:
    return int(resp.split(b" ", 2)[1]) if resp.startswith(b"HTTP/1.") else 0


def test_basic_requests_and_keep_alive_reuse_one_connection(make_server):
    srv = make_server()
    c = conn(srv)
    for _ in range(5):
        c.request("GET", "/healthz")
        r = c.getresponse()
        assert r.status == 200 and json.loads(r.read()) == {"status": "ok"}
        assert r.getheader("Server") is None and r.getheader("X-Request-Id")
    c.close()


def test_head_returns_headers_and_no_body(make_server):
    srv = make_server()
    c = conn(srv)
    c.request("HEAD", "/healthz")
    r = c.getresponse()
    assert r.status == 200 and int(r.getheader("Content-Length")) > 0 and r.read() == b""


def test_full_login_flow_over_a_real_socket(make_server):
    srv = make_server()
    c = conn(srv)
    c.request("POST", "/v1/operator/orgs", json.dumps({"slug": "acme", "name": "Acme", "admin": {"username": "root", "password": STRONG}}),
              {"Authorization": f"Bearer {OP}", "Content-Type": "application/json"})
    assert c.getresponse().read() and True
    c.request("POST", "/v1/auth/login", json.dumps({"org": "acme", "username": "root", "password": STRONG}), {"Content-Type": "application/json"})
    r = c.getresponse()
    tok = json.loads(r.read())["access_token"]
    assert r.status == 200 and r.getheader("Cache-Control") == "no-store"
    c.request("GET", "/v1/me", headers={"Authorization": f"Bearer {tok}"})
    assert json.loads(c.getresponse().read())["principal"]["username"] == "root"


def test_oversized_body_is_refused_before_it_is_read(make_server):
    srv = make_server(max_body_bytes=1024)
    r = raw(srv, b"POST /v1/auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n")
    assert status_of(r) == 413 and b"payload_too_large" in r
    c = conn(srv)
    c.request("POST", "/v1/auth/login", b"x" * 1025, {"Content-Type": "application/json"})
    assert c.getresponse().status == 413
    c = conn(srv)
    c.request("POST", "/v1/auth/login", json.dumps({"org": "a", "username": "u", "password": "p"}), {"Content-Type": "application/json"})
    assert c.getresponse().status == 401  # a body inside the limit still works


@pytest.mark.parametrize(("name", "request_bytes", "expected"), [
    ("chunked", b"POST /v1/auth/login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 501),
    ("smuggling_cl_te", b"POST /v1/auth/login HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 501),
    ("duplicate_length", b"POST /v1/auth/login HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}", 400),
    ("duplicate_auth", b"GET /v1/me HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n", 400),
    ("negative_length", b"POST /v1/auth/login HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\n", 400),
    ("hex_length", b"POST /v1/auth/login HTTP/1.1\r\nHost: x\r\nContent-Length: 0x10\r\n\r\n", 400),
    ("huge_digit_length", b"POST /v1/auth/login HTTP/1.1\r\nHost: x\r\nContent-Length: " + b"9" * 40 + b"\r\n\r\n", 400),
    ("no_leading_slash", b"GET healthz HTTP/1.1\r\nHost: x\r\n\r\n", 400),
    ("absolute_form_to_other_host", b"GET http://evil.test/healthz HTTP/1.1\r\nHost: x\r\n\r\n", 400),
    ("nul_in_path", b"GET /healthz%00 HTTP/1.1\r\nHost: x\r\n\r\n", None),
    ("bad_query", b"GET /v1/orgs?%zz=1&a HTTP/1.1\r\nHost: x\r\n\r\n", 400),
    ("options", b"OPTIONS /healthz HTTP/1.1\r\nHost: x\r\nOrigin: https://evil.test\r\nConnection: close\r\n\r\n", 405),
    ("trace", b"TRACE /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 405),
    ("http09", b"GET /healthz\r\n\r\n", None),
    ("garbage", b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" * 4, None),
])
def test_malformed_framing_is_refused_without_a_crash(make_server, name, request_bytes, expected):
    srv = make_server()
    resp = raw(srv, request_bytes, timeout=2)
    if expected is not None:
        assert status_of(resp) == expected, (name, resp[:200])
    assert b"Traceback" not in resp
    c = conn(srv)  # the server is still alive afterwards
    c.request("GET", "/healthz")
    assert c.getresponse().status == 200


def test_header_flood_and_long_lines_are_refused(make_server):
    srv = make_server()
    many = b"".join(b"X-H%d: v\r\n" % i for i in range(200))
    assert status_of(raw(srv, b"GET /healthz HTTP/1.1\r\nHost: x\r\n" + many + b"\r\n")) == 431
    assert status_of(raw(srv, b"GET /healthz HTTP/1.1\r\nHost: x\r\nX-Long: " + b"a" * 70000 + b"\r\n\r\n")) in (431, 400)
    assert status_of(raw(srv, b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\nHost: x\r\n\r\n")) in (414, 400)


def test_slow_client_is_cut_off_and_does_not_hold_the_server(make_server):
    srv = make_server(request_timeout=0.5)
    s = socket.create_connection(srv.address, timeout=5)
    s.sendall(b"POST /v1/auth/login HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{")  # promises 100 bytes, sends 1
    started = time.monotonic()
    try:
        data = s.recv(4096)
    except OSError:
        data = b""
    assert time.monotonic() - started < 3 and (data == b"" or status_of(data) in (400, 408))
    s.close()
    c = conn(srv)
    c.request("GET", "/healthz")
    assert c.getresponse().status == 200


def test_idle_keep_alive_connection_is_closed_after_the_timeout(make_server):
    srv = make_server(request_timeout=0.4)
    c = conn(srv)
    c.request("GET", "/healthz")
    r = c.getresponse()
    assert r.status == 200 and r.read()
    started = time.monotonic()
    assert c.sock.recv(10) == b""  # the server hangs up on the idle connection
    assert time.monotonic() - started < 3
    c.close()


def test_connection_limit_sheds_load_with_503_and_recovers(make_server):
    srv = make_server(request_timeout=5)
    srv.httpd._slots = threading.BoundedSemaphore(3)
    holders = [socket.create_connection(srv.address, timeout=5) for _ in range(3)]
    for h in holders:
        h.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        assert status_of(h.recv(65536)) == 200  # three keep-alive connections now occupy every slot
    shed = raw(srv, b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
    assert status_of(shed) == 503 and b"Retry-After: 1" in shed
    holders[0].close()
    deadline = time.monotonic() + 3
    ok = False
    while time.monotonic() < deadline and not ok:
        ok = status_of(raw(srv, b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")) == 200
        time.sleep(0.05)
    assert ok
    for h in holders[1:]:
        h.close()


def test_expect_100_continue_respects_the_body_limit(make_server):
    srv = make_server(max_body_bytes=1024)
    big = raw(srv, b"POST /v1/auth/login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n")
    assert status_of(big) == 413 and b"100 Continue" not in big
    s = socket.create_connection(srv.address, timeout=3)
    body = b'{"org":"a","username":"u","password":"p"}'
    s.sendall(b"POST /v1/auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nExpect: 100-continue\r\nContent-Length: %d\r\n\r\n" % len(body))
    assert s.recv(100).startswith(b"HTTP/1.1 100")
    s.sendall(body)
    assert status_of(s.recv(65536)) == 401
    s.close()


def test_forwarded_for_is_ignored_unless_configured_and_used_for_rate_limits(make_server):
    srv = make_server(auth_rate_limit_per_minute=3)
    codes = []
    for i in range(6):  # spoofing X-Forwarded-For must not buy fresh rate-limit buckets
        c = conn(srv)
        c.request("POST", "/v1/auth/login", json.dumps({"org": "a", "username": f"u{i}", "password": "p"}),
                  {"Content-Type": "application/json", "X-Forwarded-For": f"198.51.100.{i}"})
        codes.append(c.getresponse().status)
    assert codes == [401] * 3 + [429] * 3
    trusted = make_server(auth_rate_limit_per_minute=3, trust_forwarded_for=True)
    codes = []
    for i in range(6):
        c = conn(trusted)
        c.request("POST", "/v1/auth/login", json.dumps({"org": "a", "username": f"v{i}", "password": "p"}),
                  {"Content-Type": "application/json", "X-Forwarded-For": f"198.51.100.{i // 3}"})
        codes.append(c.getresponse().status)
    assert codes == [401] * 3 + [401] * 3  # two distinct forwarded clients, three requests each


def test_graceful_shutdown_finishes_inflight_work_and_then_refuses(make_server):
    srv = make_server()
    release = threading.Event()
    entered = threading.Event()
    real = srv.app._dispatch  # noqa: SLF001

    def slow(ctx):
        entered.set()
        release.wait(5)
        return real(ctx)

    srv.app._dispatch = slow  # type: ignore[method-assign]  # noqa: SLF001
    results: list[int] = []

    def request():
        c = conn(srv, timeout=10)
        c.request("GET", "/healthz")
        results.append(c.getresponse().status)

    t = threading.Thread(target=request)
    t.start()
    assert entered.wait(3)
    done: list[bool] = []
    stopper = threading.Thread(target=lambda: done.append(srv.shutdown(grace=5)))
    stopper.start()
    time.sleep(0.3)
    assert stopper.is_alive()  # still waiting for the in-flight request
    release.set()
    t.join(5)
    stopper.join(5)
    assert results == [200] and done == [True]
    with pytest.raises(OSError):
        socket.create_connection(srv.address, timeout=1)


def test_shutdown_reports_when_the_grace_period_is_exceeded(make_server):
    srv = make_server()
    release = threading.Event()
    entered = threading.Event()
    real = srv.app._dispatch  # noqa: SLF001

    def stuck(ctx):
        entered.set()
        release.wait(5)
        return real(ctx)

    srv.app._dispatch = stuck  # type: ignore[method-assign]  # noqa: SLF001
    t = threading.Thread(target=lambda: conn(srv, 10).request("GET", "/healthz"))
    t.start()
    assert entered.wait(3)
    assert srv.shutdown(grace=0.2) is False
    release.set()
    t.join(5)


def test_concurrent_clients_get_consistent_answers(make_server):
    srv = make_server()
    c = conn(srv)
    c.request("POST", "/v1/operator/orgs", json.dumps({"slug": "acme", "name": "Acme", "admin": {"username": "root", "password": STRONG}}),
              {"Authorization": f"Bearer {OP}", "Content-Type": "application/json"})
    c.getresponse().read()
    out: list[int] = []
    lock = threading.Lock()

    def work():
        cc = conn(srv, timeout=15)
        for _ in range(3):
            cc.request("POST", "/v1/auth/login", json.dumps({"org": "acme", "username": "root", "password": STRONG}), {"Content-Type": "application/json"})
            r = cc.getresponse()
            r.read()
            with lock:
                out.append(r.status)

    threads = [threading.Thread(target=work) for _ in range(6)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert out == [200] * 18


def test_keep_alive_requests_are_not_delayed_by_nagle_and_delayed_ack(make_server):
    """Regression: the response was written as two small sends with Nagle enabled, so every keep-alive request after the
    first waited for the client's delayed ACK (measured 44 ms per request). Forty sequential requests took 1.8 s."""
    srv = make_server()
    c = conn(srv)
    c.request("GET", "/healthz")
    c.getresponse().read()
    t0 = time.perf_counter()
    for _ in range(40):
        c.request("GET", "/healthz")
        r = c.getresponse()
        assert r.status == 200
        r.read()
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.9, f"40 keep-alive round trips took {elapsed:.2f}s (the Nagle stall costs about 40 ms each)"
    c.close()

"""Socket layer: bounded threading HTTP/1.1 server around `App`, with graceful shutdown.

Limits enforced here (before any application code runs): header count and line length (stdlib), request body size,
per-connection socket timeout (slow clients), maximum concurrent connections, no chunked request bodies, one value per
security-relevant header. TLS is expected to be terminated by a reverse proxy (docs/DEPLOYMENT.md); the server refuses to
trust forwarded client addresses unless configured to.
"""

from __future__ import annotations

import signal
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

from .app import App
from .framework import Request, Response

if TYPE_CHECKING:
    from ..core import Core

_SINGLE = ("authorization", "content-length", "content-type", "host", "transfer-encoding", "if-match", "traceparent")
BODY_METHODS = ("POST", "PUT", "PATCH")


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    allow_reuse_address = True

    def __init__(self, addr, handler, app: App, max_connections: int):
        self.app = app
        self._slots = threading.BoundedSemaphore(max_connections)
        super().__init__(addr, handler)

    def process_request(self, request, client_address):  # type: ignore[override]
        if not self._slots.acquire(blocking=False):  # shed load instead of queueing unbounded threads
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):  # type: ignore[override]
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _Server  # type: ignore[assignment]

    def send_response(self, code: int, message: str | None = None) -> None:
        """Like the stdlib, but with no `Server` header: software and version are not advertised."""
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())

    def setup(self) -> None:
        self.timeout = self.server.app.core.settings.request_timeout  # type: ignore[misc]  # per-connection socket timeout, read by StreamRequestHandler.setup
        super().setup()
        # The response is written as headers then body. Without TCP_NODELAY, Nagle's algorithm holds the second
        # write until the client's delayed ACK (about 40 ms) on every keep-alive request. Measured before the fix:
        # every round trip took 44 ms; see docs/BENCHMARKS.md.
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:  # pragma: no cover (not a TCP socket)
            pass

    def log_message(self, *a, **k) -> None:  # request logging is structured and done by App
        pass

    def handle_expect_100(self) -> bool:
        cl = self.headers.get("Content-Length", "0")
        if not (cl.isascii() and cl.isdigit()) or len(cl) > 10:
            self._reject(400, "invalid_request", "bad Content-Length")
            return False
        if int(cl) > self.server.app.core.settings.max_body_bytes:
            self._reject(413, "payload_too_large", "request body too large")
            return False
        return super().handle_expect_100()

    def _client_ip(self) -> str:
        s = self.server.app.core.settings
        if s.trust_forwarded_for:
            xff = self.headers.get("X-Forwarded-For", "")
            if xff:
                return xff.split(",")[-1].strip()[:64] or self.client_address[0]
        return self.client_address[0]

    def _reject(self, status: int, code: str, message: str) -> None:
        resp = self.server.app._error(status, code, message, "-", {"Connection": "close"})  # noqa: SLF001
        self.server.app._finish(resp, Request(self.command or "-", "-"), None, None, "-", "0" * 32, "0" * 16, time.perf_counter())  # noqa: SLF001
        self.close_connection = True
        self._write(resp, head=False)

    def _write(self, resp: Response, *, head: bool) -> None:
        self.send_response(resp.status)
        self.send_header("Content-Type", resp.content_type)
        self.send_header("Content-Length", str(len(resp.body)))
        for k, v in resp.headers.items():
            self.send_header(k, v)
        if (self.close_connection or self.server.app.draining) and "Connection" not in resp.headers:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if not head and resp.status not in (204, 304) and resp.body:
            self.wfile.write(resp.body)

    def _serve(self) -> None:
        s = self.server.app.core.settings
        headers = {k.lower(): v for k, v in self.headers.items()}
        for name in _SINGLE:
            if len(self.headers.get_all(name) or []) > 1:
                return self._reject(400, "invalid_request", f"duplicate {name} header")
        if "transfer-encoding" in headers:
            return self._reject(501, "not_implemented", "chunked request bodies are not supported")
        body = b""
        if "content-length" in headers:
            cl = headers["content-length"]
            if not (cl.isascii() and cl.isdigit()) or len(cl) > 10:
                return self._reject(400, "invalid_request", "bad Content-Length")
            n = int(cl)
            if n > s.max_body_bytes:
                return self._reject(413, "payload_too_large", "request body too large")
            if n:
                body = self.rfile.read(n)
                if len(body) != n:
                    return self._reject(400, "invalid_request", "truncated body")
        elif self.command in BODY_METHODS:
            pass  # an empty body; routes that need one will say so
        parts = urlsplit(self.path)
        if not self.path.startswith("/") or "\x00" in self.path or len(self.path) > 4096:
            return self._reject(400, "invalid_request", "bad request target")
        try:
            query = parse_qs(parts.query, keep_blank_values=True, max_num_fields=50, strict_parsing=bool(parts.query))
        except ValueError:
            return self._reject(400, "invalid_request", "malformed query string")
        method = "GET" if self.command == "HEAD" else self.command
        req = Request(method, parts.path, query, headers, body, self._client_ip(), parts.query)
        resp = self.server.app.handle(req)
        self._write(resp, head=self.command == "HEAD")

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _serve

    def do_OPTIONS(self) -> None:  # no CORS: cross-origin browser access is not offered
        self._reject(405, "method_not_allowed", "method not allowed")

    do_TRACE = do_CONNECT = do_OPTIONS


class IdentityServer:
    def __init__(self, core: Core, *, host: str | None = None, port: int | None = None, app: App | None = None, max_connections: int = 128):
        s = core.settings
        self.core = core
        self.app = app or App(core)
        self.httpd = _Server((host or s.host, s.port if port is None else port), _Handler, self.app, max_connections)
        self._thread: threading.Thread | None = None
        self._stopped = threading.Event()

    @property
    def address(self) -> tuple[str, int]:
        return self.httpd.server_address[:2]  # type: ignore[return-value]

    @property
    def url(self) -> str:
        h, p = self.address
        return f"http://{h}:{p}"

    def start(self) -> IdentityServer:
        self._thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True, name="identity-http")
        self._thread.start()
        self.app.logger.log("info", "listening", address=f"{self.address[0]}:{self.address[1]}")
        return self

    def serve_forever(self) -> None:
        """Run until SIGTERM or SIGINT, then shut down gracefully."""
        self.start()

        def stop(signum, _frame) -> None:
            self.app.logger.log("info", "signal", signum=signum)
            self._stopped.set()

        old = {sig: signal.signal(sig, stop) for sig in (signal.SIGTERM, signal.SIGINT)}
        try:
            self._stopped.wait()
        finally:
            for sig, h in old.items():
                signal.signal(sig, h)
            self.shutdown()

    def shutdown(self, grace: float | None = None) -> bool:
        """Fail readiness, stop accepting, let in-flight requests finish (up to `grace`), then close. True if drained."""
        grace = self.core.settings.shutdown_grace_seconds if grace is None else grace
        self.core.draining = True
        self.app.logger.log("info", "draining", inflight=self.app.inflight)
        self.httpd.shutdown()
        deadline = time.monotonic() + grace
        while self.app.inflight > 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        drained = self.app.inflight == 0
        self.httpd.server_close()
        if self._thread:
            self._thread.join(timeout=2)
        self.app.logger.log("info" if drained else "warning", "stopped", drained=drained, inflight=self.app.inflight)
        return drained

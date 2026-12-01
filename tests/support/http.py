"""In-process HTTP client: builds Request objects and calls App.handle, so API tests need no sockets."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from urllib.parse import parse_qs, urlencode, urlsplit

from identity_core.server.app import App
from identity_core.server.framework import Request


@dataclass
class R:
    status: int
    headers: dict
    body: bytes

    @property
    def json(self):
        return json.loads(self.body) if self.body else None

    @property
    def text(self) -> str:
        return self.body.decode()

    def __getitem__(self, k):
        return self.json[k]

    def __contains__(self, k):
        return k in (self.json or {})


class Client:
    def __init__(self, app: App, ip: str = "203.0.113.7"):
        self.app, self.ip = app, ip

    def request(self, method: str, path: str, *, json_body=None, form: dict | None = None, raw: bytes | None = None, token: str | None = None,
                headers: dict | None = None, basic: tuple[str, str] | None = None, ctype: str | None = None, ip: str | None = None) -> R:
        parts = urlsplit(path)
        h = {k.lower(): v for k, v in (headers or {}).items()}
        body = b""
        if json_body is not None:
            body, h["content-type"] = json.dumps(json_body).encode(), ctype or "application/json"
        elif form is not None:
            body, h["content-type"] = urlencode(form).encode(), ctype or "application/x-www-form-urlencoded"
        elif raw is not None:
            body = raw
            h["content-type"] = ctype or "application/json"
        if token:
            h["authorization"] = f"Bearer {token}"
        if basic:
            h["authorization"] = "Basic " + base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
        req = Request(method, parts.path, parse_qs(parts.query, keep_blank_values=True), h, body, ip or self.ip, parts.query)
        resp = self.app.handle(req)
        return R(resp.status, {**resp.headers, "Content-Type": resp.content_type}, resp.body)

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.request("POST", path, json_body=body if body is not None else kw.pop("json_body", None), **kw)

    def put(self, path, body=None, **kw):
        return self.request("PUT", path, json_body=body, **kw)

    def patch(self, path, body=None, **kw):
        return self.request("PATCH", path, json_body=body, **kw)

    def delete(self, path, **kw):
        return self.request("DELETE", path, **kw)

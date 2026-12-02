"""Request/response types, router, rate limiter, structured logger and request context. No sockets in here:
the application is a pure function from Request to Response so it can be tested without a network."""

from __future__ import annotations

import json
import re
import sys
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import IO, TYPE_CHECKING, Any
from urllib.parse import unquote

from ..authn.tokens import Verified
from ..errors import PermissionDenied, ValidationError

if TYPE_CHECKING:
    from ..core import Core

SENSITIVE_KEYS = ("password", "secret", "token", "authorization", "code", "verifier", "assertion", "cookie", "key")


@dataclass
class Request:
    method: str
    path: str
    query: dict[str, list[str]] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)  # lower-case names
    body: bytes = b""
    ip: str = "-"
    raw_query: str = ""

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())

    def q1(self, name: str) -> str | None:
        v = self.query.get(name)
        if v is None:
            return None
        if len(v) != 1:
            raise ValidationError(f"query parameter {name!r} must appear once")
        return v[0]


@dataclass
class Response:
    status: int = 200
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    content_type: str = "application/json"

    @staticmethod
    def json(status: int, obj: Any, headers: dict[str, str] | None = None, content_type: str = "application/json") -> Response:
        return Response(status, json.dumps(obj, separators=(",", ":"), default=_default).encode(), dict(headers or {}), content_type)

    @staticmethod
    def redirect(location: str, status: int = 302) -> Response:
        return Response(status, b"", {"Location": location})


def _default(o: Any) -> Any:
    if isinstance(o, set | frozenset | tuple):
        return list(o)
    if hasattr(o, "to_dict"):
        return o.to_dict()
    raise TypeError(f"not serialisable: {type(o).__name__}")


# --------------------------------------------------------------------------- router
@dataclass(frozen=True)
class Route:
    method: str
    pattern: str
    handler: Callable[[Ctx], Any]
    auth: str  # none | bearer | operator | scim
    limit: str  # general | auth | scim
    body: str  # none | json | form
    regex: re.Pattern
    params: tuple[str, ...]
    org_scoped: bool
    optional_body: bool = False
    scim: bool = False


_PARAM = re.compile(r"\{(\w+)\}")


class Router:
    def __init__(self) -> None:
        self.routes: list[Route] = []

    def add(self, method: str, pattern: str, *, auth: str = "bearer", limit: str = "general", body: str = "none",
            optional_body: bool = False, scim: bool = False) -> Callable:
        def deco(fn: Callable[[Ctx], Any]) -> Callable:
            names = tuple(_PARAM.findall(pattern))
            rx = re.compile("^" + _PARAM.sub(lambda m: f"(?P<{m.group(1)}>[^/]+)", re.escape(pattern).replace(r"\{", "{").replace(r"\}", "}")) + "$")
            self.routes.append(Route(method, pattern, fn, auth, limit, body, rx, names, "org" in names, optional_body, scim))
            return fn
        return deco

    def match(self, method: str, path: str) -> tuple[Route | None, dict[str, str], bool]:
        """Returns (route, params, path_exists_with_other_method)."""
        other = False
        for r in self.routes:
            m = r.regex.match(path)
            if not m:
                continue
            if r.method != method:
                other = True
                continue
            params = {}
            for k, v in m.groupdict().items():
                v = unquote(v)
                if not v or len(v) > 300 or any(ord(c) < 0x20 or c in "/\\\x7f" for c in v):
                    return None, {}, False
                params[k] = v
            return r, params, False
        return None, {}, other


# --------------------------------------------------------------------------- rate limiting
class RateLimiter:
    """Token bucket per (class, client). Memory is bounded: the least recently used buckets are evicted."""

    def __init__(self, clock: Callable[[], float], *, limits: dict[str, int], max_keys: int = 50_000):
        self.clock, self.limits, self.max_keys = clock, limits, max_keys
        self._b: OrderedDict[tuple[str, str], tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, klass: str, who: str) -> tuple[bool, float]:
        per_min = self.limits.get(klass, self.limits["general"])
        cap, rate, now = float(per_min), per_min / 60.0, self.clock()
        key = (klass, who)
        with self._lock:
            tokens, last = self._b.pop(key, (cap, now))
            tokens = min(cap, tokens + max(0.0, now - last) * rate)
            ok = tokens >= 1.0
            if ok:
                tokens -= 1.0
            self._b[key] = (tokens, now)
            while len(self._b) > self.max_keys:
                self._b.popitem(last=False)
            return ok, 0.0 if ok else (1.0 - tokens) / rate


# --------------------------------------------------------------------------- logging
def redact(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "[depth]"
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if any(s in str(k).lower() for s in SENSITIVE_KEYS) else redact(v, depth + 1)) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [redact(v, depth + 1) for v in value[:50]]
    if isinstance(value, str) and len(value) > 300:
        return value[:300] + "..."
    return value


class JsonLogger:
    LEVELS = {"debug": 10, "info": 20, "warning": 30, "error": 40}

    def __init__(self, stream: IO[str] | None = None, level: str = "info", clock: Callable[[], float] = time.time):
        self.stream, self.level, self.clock = stream or sys.stderr, self.LEVELS.get(level, 20), clock
        self._lock = threading.Lock()

    def log(self, level: str, event: str, **fields: Any) -> None:
        if self.LEVELS[level] < self.level:
            return
        line = json.dumps({"ts": round(self.clock(), 3), "level": level, "event": event, **redact(fields)}, separators=(",", ":"), default=str)
        with self._lock:
            self.stream.write(line + "\n")
            self.stream.flush()


# --------------------------------------------------------------------------- context
class Ctx:
    """Everything a handler needs. Handlers never touch sockets or raw headers."""

    def __init__(self, core: Core, req: Request, route: Route, params: dict[str, str], request_id: str):
        self.core, self.req, self.route, self.params, self.request_id = core, req, route, params, request_id
        self.who: Verified | None = None
        self.org_id: str | None = None
        self.body: Any = None
        self.form: dict[str, str] = {}
        self.scim: dict | None = None
        self.basic: tuple[str, str] | None = None
        self.log_extra: dict[str, Any] = {}

    @property
    def org(self) -> str:
        """The organization this request is bound to (the caller's own, or the SCIM credential's). Handlers of
        routes with authentication class `bearer` or `scim` may rely on it; it is never taken from the URL alone."""
        if self.org_id is None:
            raise AssertionError("internal invariant violated")
        return self.org_id

    @property
    def actor(self) -> str:
        """The authenticated principal id of a bearer-authenticated request."""
        if self.who is None:
            raise AssertionError("internal invariant violated")
        return self.who.principal_id

    # ---- authorization
    def require(self, action: str) -> None:
        """Check the caller may perform `action` on their own organization. Raises PermissionDenied (403)."""
        who, org = self.who, self.org_id
        if not (who is not None and org is not None):
            raise AssertionError("internal invariant violated")
        d = self.core.authorizer.check(org, who.principal_id, action, f"org:{org}")
        if not d.allowed:
            with self.core.db.tx() as tx:
                self.core.events.emit(tx, org, "admin_denied", principal_id=who.principal_id, ip=self.req.ip, detail={"action": action, "route": self.route.pattern})
            raise PermissionDenied("not permitted", details={"action": action})

    # ---- body helpers (all raise ValidationError, which the app renders as 400)
    def obj(self) -> dict:
        if not isinstance(self.body, dict):
            raise ValidationError("a JSON object body is required")
        return self.body

    def field(self, name: str, typ: type | tuple, *, required: bool = True, default: Any = None) -> Any:
        b = self.obj()
        if name not in b or b[name] is None:
            if required:
                raise ValidationError(f"{name} is required")
            return default
        v = b[name]
        types = typ if isinstance(typ, tuple) else (typ,)
        if not isinstance(v, typ) or (isinstance(v, bool) and bool not in types):
            raise ValidationError(f"{name} has the wrong type")
        return v

    def only(self, *names: str) -> dict:
        """Reject unknown fields so a typo cannot silently drop a security-relevant setting."""
        unknown = set(self.obj()) - set(names)
        if unknown:
            raise ValidationError(f"unknown fields: {sorted(unknown)}")
        return self.obj()

    def limit(self, default: int = 100, maximum: int = 500) -> int:
        raw = self.req.q1("limit")
        if raw is None:
            return default
        if not (raw.isascii() and raw.isdigit()) or not 1 <= int(raw) <= maximum:
            raise ValidationError(f"limit must be an integer in 1..{maximum}")
        return int(raw)


HANDLED = (ValueError,)

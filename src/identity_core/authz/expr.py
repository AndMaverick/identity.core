"""A small, safe, non-eval condition language for attribute-based access control.

Grammar (lowest to highest precedence):
    expr      := or
    or        := and ( ("or" | "||") and )*
    and       := not ( ("and" | "&&") not )*
    not       := ("not" | "!") not | comparison
    comparison:= primary [ ("==" | "!=" | "<" | "<=" | ">" | ">=" | "in" | "contains"
                           | "startswith" | "endswith") primary ]
    primary   := NUMBER | STRING | "true" | "false" | "null" | "[" [expr {"," expr}] "]"
               | IDENT {"." IDENT} | IDENT "(" [expr {"," expr}] ")" | "(" expr ")"

There is no attribute access on host objects, no arithmetic, no assignment, no regex, no loops, and no
way to reach Python builtins. Values are JSON data. Size, depth and evaluation step budgets bound the
cost of any expression. Missing attributes evaluate to null.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from ..errors import ExpressionError

MAX_SOURCE = 2048
MAX_DEPTH = 24
MAX_NODES = 256
MAX_LIST = 100
MAX_STRING = 256
MAX_STEPS = 4000
ROOTS = ("subject", "resource", "env", "action")
FUNCS = {"len": 1, "lower": 1, "upper": 1, "has": 1, "ip_in": 2, "hour": 1, "weekday": 1}
_KEYWORDS = {"and", "or", "not", "in", "contains", "startswith", "endswith", "true", "false", "null"}


class EvalError(Exception):
    """Runtime evaluation failure (type mismatch, budget). Callers decide fail-open/closed per effect."""


# --------------------------------------------------------------------------- AST ---------
@dataclass(frozen=True)
class Lit:
    value: Any


@dataclass(frozen=True)
class Path:
    parts: tuple[str, ...]


@dataclass(frozen=True)
class ListLit:
    items: tuple


@dataclass(frozen=True)
class Call:
    name: str
    args: tuple


@dataclass(frozen=True)
class Not:
    operand: Any


@dataclass(frozen=True)
class Logic:
    op: str  # "and" | "or"
    left: Any
    right: Any


@dataclass(frozen=True)
class Cmp:
    op: str
    left: Any
    right: Any


# --------------------------------------------------------------------------- lexer --------
@dataclass(frozen=True)
class Tok:
    kind: str  # num str ident op punct end
    value: Any
    pos: int


_OPS2 = ("==", "!=", "<=", ">=", "&&", "||")
_OPS1 = ("<", ">", "!")
_PUNCT = "(),.[]"
# ASCII only: str.isdigit()/isalpha() accept Unicode digits and letters that int() and the grammar reject.
_DIGITS = frozenset("0123456789")
_IDENT_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
_IDENT_BODY = _IDENT_START | _DIGITS


def tokenize(src: str) -> list[Tok]:
    if not isinstance(src, str):
        raise ExpressionError("expression must be a string")
    if len(src) > MAX_SOURCE:
        raise ExpressionError(f"expression longer than {MAX_SOURCE} characters")
    out: list[Tok] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c in " \t\r\n":
            i += 1
        elif c in _DIGITS or (c == "-" and i + 1 < n and src[i + 1] in _DIGITS and (not out or out[-1].kind in ("op", "kw") or out[-1].value in ("(", ",", "["))):
            j = i + 1
            seen_dot = False
            while j < n and (src[j] in _DIGITS or (src[j] == "." and not seen_dot and j + 1 < n and src[j + 1] in _DIGITS)):
                seen_dot = seen_dot or src[j] == "."
                j += 1
            text = src[i:j]
            if len(text) > 18:
                raise ExpressionError("number too long", details={"pos": i})
            out.append(Tok("num", float(text) if seen_dot else int(text), i))
            i = j
        elif c in "\"'":
            j, buf = i + 1, []
            while True:
                if j >= n:
                    raise ExpressionError("unterminated string", details={"pos": i})
                ch = src[j]
                if ch == c:
                    break
                if ch == "\\":
                    j += 1
                    if j >= n or src[j] not in ("\\", "'", '"', "n", "t"):
                        raise ExpressionError("bad escape", details={"pos": j})
                    buf.append({"n": "\n", "t": "\t"}.get(src[j], src[j]))
                else:
                    buf.append(ch)
                if len(buf) > MAX_STRING:
                    raise ExpressionError("string literal too long", details={"pos": i})
                j += 1
            out.append(Tok("str", "".join(buf), i))
            i = j + 1
        elif c in _IDENT_START:
            j = i + 1
            while j < n and src[j] in _IDENT_BODY:
                j += 1
            word = src[i:j]
            out.append(Tok("kw" if word in _KEYWORDS else "ident", word, i))
            i = j
        elif src[i : i + 2] in _OPS2:
            out.append(Tok("op", src[i : i + 2], i))
            i += 2
        elif c in _OPS1:
            out.append(Tok("op", c, i))
            i += 1
        elif c in _PUNCT:
            out.append(Tok("punct", c, i))
            i += 1
        else:
            raise ExpressionError(f"unexpected character {c!r}", details={"pos": i})
    out.append(Tok("end", None, n))
    return out


# --------------------------------------------------------------------------- parser -------
class _Parser:
    def __init__(self, toks: list[Tok]):
        self.toks, self.i, self.nodes = toks, 0, 0

    def peek(self) -> Tok:
        return self.toks[self.i]

    def take(self) -> Tok:
        t = self.toks[self.i]
        self.i += 1
        return t

    def is_(self, kind: str, value: Any = None) -> bool:
        t = self.peek()
        return t.kind == kind and (value is None or t.value == value)

    def fail(self, msg: str) -> ExpressionError:
        return ExpressionError(msg, details={"pos": self.peek().pos})

    def count(self) -> None:
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise ExpressionError(f"expression has more than {MAX_NODES} nodes")

    def parse(self) -> Any:
        node = self.or_(0)
        if not self.is_("end"):
            raise self.fail("unexpected trailing input")
        return node

    def or_(self, d: int) -> Any:
        left = self.and_(d)
        while self.is_("kw", "or") or self.is_("op", "||"):
            self.take()
            self.count()
            left = Logic("or", left, self.and_(d))
        return left

    def and_(self, d: int) -> Any:
        left = self.not_(d)
        while self.is_("kw", "and") or self.is_("op", "&&"):
            self.take()
            self.count()
            left = Logic("and", left, self.not_(d))
        return left

    def not_(self, d: int) -> Any:
        if d > MAX_DEPTH:
            raise self.fail("expression nested too deeply")
        if self.is_("kw", "not") or self.is_("op", "!"):
            self.take()
            self.count()
            return Not(self.not_(d + 1))
        return self.cmp_(d)

    def cmp_(self, d: int) -> Any:
        left = self.primary(d)
        t = self.peek()
        if (t.kind == "op" and t.value in ("==", "!=", "<", "<=", ">", ">=")) or (
            t.kind == "kw" and t.value in ("in", "contains", "startswith", "endswith")
        ):
            self.take()
            self.count()
            return Cmp(t.value, left, self.primary(d))
        return left

    def primary(self, d: int) -> Any:
        if d > MAX_DEPTH:
            raise self.fail("expression nested too deeply")
        t = self.take()
        self.count()
        if t.kind in ("num", "str"):
            return Lit(t.value)
        if t.kind == "kw" and t.value in ("true", "false", "null"):
            return Lit({"true": True, "false": False, "null": None}[t.value])
        if t.kind == "punct" and t.value == "(":
            node = self.or_(d + 1)
            if not (self.is_("punct", ")") and self.take()):
                raise self.fail("expected ')'")
            return node
        if t.kind == "punct" and t.value == "[":
            items = []
            if not self.is_("punct", "]"):
                while True:
                    items.append(self.or_(d + 1))
                    if len(items) > MAX_LIST:
                        raise self.fail("list literal too long")
                    if self.is_("punct", ","):
                        self.take()
                        continue
                    break
            if not (self.is_("punct", "]") and self.take()):
                raise self.fail("expected ']'")
            return ListLit(tuple(items))
        if t.kind == "ident":
            if self.is_("punct", "("):
                self.take()
                if t.value not in FUNCS:
                    raise ExpressionError(f"unknown function {t.value!r}", details={"pos": t.pos})
                args = []
                if not self.is_("punct", ")"):
                    while True:
                        args.append(self.or_(d + 1))
                        if self.is_("punct", ","):
                            self.take()
                            continue
                        break
                if not (self.is_("punct", ")") and self.take()):
                    raise self.fail("expected ')'")
                if len(args) != FUNCS[t.value]:
                    raise ExpressionError(f"{t.value}() takes {FUNCS[t.value]} argument(s)", details={"pos": t.pos})
                if t.value == "has" and not isinstance(args[0], Path):
                    raise ExpressionError("has() requires an attribute path", details={"pos": t.pos})
                return Call(t.value, tuple(args))
            if t.value not in ROOTS:
                raise ExpressionError(f"unknown identifier {t.value!r}; expected one of {ROOTS}", details={"pos": t.pos})
            parts = [t.value]
            while self.is_("punct", "."):
                self.take()
                nxt = self.take()
                if nxt.kind not in ("ident", "kw"):
                    raise ExpressionError("expected attribute name after '.'", details={"pos": nxt.pos})
                self.count()
                parts.append(nxt.value)
                if len(parts) > 8:
                    raise self.fail("attribute path too deep")
            return Path(tuple(parts))
        raise ExpressionError("unexpected token", details={"pos": t.pos})


def parse(src: str) -> Any:
    return _Parser(tokenize(src)).parse()


# --------------------------------------------------------------------------- evaluation ---
class _Budget:
    __slots__ = ("steps",)

    def __init__(self) -> None:
        self.steps = MAX_STEPS

    def spend(self) -> None:
        self.steps -= 1
        if self.steps < 0:
            raise EvalError("evaluation step budget exceeded")


def _num(v: Any) -> bool:
    return isinstance(v, int | float) and not isinstance(v, bool)


def evaluate(node: Any, env: dict[str, Any], *, now_used: list[bool] | None = None) -> Any:
    return _eval(node, env, _Budget(), now_used)


def _eval(node: Any, env: dict, b: _Budget, now_used: list[bool] | None) -> Any:
    b.spend()
    if isinstance(node, Lit):
        return node.value
    if isinstance(node, Path):
        if now_used is not None and node.parts[:2] == ("env", "now"):
            now_used[0] = True
        cur: Any = env.get(node.parts[0])
        for p in node.parts[1:]:
            if not isinstance(cur, dict):
                return None
            cur = cur.get(p)
        return cur
    if isinstance(node, ListLit):
        return [_eval(x, env, b, now_used) for x in node.items]
    if isinstance(node, Not):
        return not _truthy(_eval(node.operand, env, b, now_used))
    if isinstance(node, Logic):
        left = _truthy(_eval(node.left, env, b, now_used))
        if node.op == "and":
            return left and _truthy(_eval(node.right, env, b, now_used))
        return left or _truthy(_eval(node.right, env, b, now_used))
    if isinstance(node, Cmp):
        return _cmp(node.op, _eval(node.left, env, b, now_used), _eval(node.right, env, b, now_used))
    if isinstance(node, Call):
        return _call(node, env, b, now_used)
    raise EvalError("unknown node")  # pragma: no cover


def _truthy(v: Any) -> bool:
    if v is None or v is False:
        return False
    if v is True:
        return True
    raise EvalError("condition operands must be boolean or null")


def _cmp(op: str, a: Any, c: Any) -> bool:
    if op == "==":
        return _eq(a, c)
    if op == "!=":
        return not _eq(a, c)
    if op in ("<", "<=", ">", ">="):
        if a is None or c is None:
            return False
        if _num(a) and _num(c):
            pass
        elif isinstance(a, str) and isinstance(c, str):
            pass
        else:
            raise EvalError("ordering requires two numbers or two strings")
        return {"<": a < c, "<=": a <= c, ">": a > c, ">=": a >= c}[op]
    if op == "in":
        if a is None or c is None:
            return False
        if isinstance(c, list):
            return any(_eq(a, x) for x in c)
        if isinstance(c, str) and isinstance(a, str):
            return a in c
        raise EvalError("'in' requires a list or string on the right")
    if op == "contains":
        if a is None or c is None:
            return False
        if isinstance(a, list):
            return any(_eq(x, c) for x in a)
        if isinstance(a, str) and isinstance(c, str):
            return c in a
        raise EvalError("'contains' requires a list or string on the left")
    if op in ("startswith", "endswith"):
        if a is None or c is None:
            return False
        if not (isinstance(a, str) and isinstance(c, str)):
            raise EvalError(f"'{op}' requires strings")
        return a.startswith(c) if op == "startswith" else a.endswith(c)
    raise EvalError("unknown operator")  # pragma: no cover


def _eq(a: Any, c: Any) -> bool:
    if isinstance(a, bool) or isinstance(c, bool):
        return a is c
    if _num(a) and _num(c):
        return a == c
    return type(a) is type(c) and a == c


def _call(node: Call, env: dict, b: _Budget, now_used: list[bool] | None) -> Any:
    name = node.name
    if name == "has":
        return _eval(node.args[0], env, b, now_used) is not None
    args = [_eval(a, env, b, now_used) for a in node.args]
    if name == "len":
        if isinstance(args[0], str | list | dict):
            return len(args[0])
        if args[0] is None:
            return 0
        raise EvalError("len() requires a string, list or object")
    if name in ("lower", "upper"):
        if args[0] is None:
            return None
        if not isinstance(args[0], str):
            raise EvalError(f"{name}() requires a string")
        return args[0].lower() if name == "lower" else args[0].upper()
    if name == "ip_in":
        ip, nets = args
        if ip is None or nets is None:
            return False
        if isinstance(nets, str):
            nets = [nets]
        if not isinstance(ip, str) or not isinstance(nets, list):
            raise EvalError("ip_in(ip, cidr_or_list) requires strings")
        try:
            addr = ipaddress.ip_address(ip)
            return any(addr in ipaddress.ip_network(n, strict=False) for n in nets if isinstance(n, str))
        except ValueError:
            return False
    if name in ("hour", "weekday"):
        if args[0] is None:
            return None
        if not _num(args[0]):
            raise EvalError(f"{name}() requires epoch seconds")
        secs = int(args[0])
        return (secs // 3600) % 24 if name == "hour" else ((secs // 86400) + 3) % 7  # 1970-01-01 was a Thursday; 0=Monday
    raise EvalError("unknown function")  # pragma: no cover


# --------------------------------------------------------------------------- analysis ----
def paths(node: Any) -> set[tuple[str, ...]]:
    out: set[tuple[str, ...]] = set()
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, Path):
            out.add(n.parts)
        elif isinstance(n, Not):
            stack.append(n.operand)
        elif isinstance(n, Logic | Cmp):
            stack.extend((n.left, n.right))
        elif isinstance(n, ListLit):
            stack.extend(n.items)
        elif isinstance(n, Call):
            stack.extend(n.args)
    return out


def equality_constraints(node: Any) -> dict[tuple[str, ...], Any] | None:
    """If `node` is a pure conjunction of `path == literal`, return {path: literal}. Otherwise None.

    A conjunction that constrains one path to two different literals is unsatisfiable (returned as is;
    callers detect that). Used by conflict detection to prove two conditions can never both hold.
    """
    out: dict[tuple[str, ...], Any] = {}

    def walk(n: Any) -> bool:
        if isinstance(n, Logic) and n.op == "and":
            return walk(n.left) and walk(n.right)
        if isinstance(n, Cmp) and n.op == "==":
            for a, c in ((n.left, n.right), (n.right, n.left)):
                if isinstance(a, Path) and isinstance(c, Lit) and c.value is not None:
                    if a.parts in out and not _eq(out[a.parts], c.value):
                        out[a.parts + ("<conflict>",)] = c.value
                    out.setdefault(a.parts, c.value)
                    return True
        return False

    return out if walk(node) else None


def provably_disjoint(a: Any, b: Any) -> bool:
    ca, cb = equality_constraints(a), equality_constraints(b)
    if ca is None or cb is None:
        return False
    if any(k[-1] == "<conflict>" for k in ca) or any(k[-1] == "<conflict>" for k in cb):
        return True
    return any(p in cb and not _eq(v, cb[p]) for p, v in ca.items())

"""The ABAC expression language: grammar, semantics, safety limits."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from identity_core.authz import expr
from identity_core.errors import ExpressionError

ENV = {
    "subject": {"id": "usr_1", "dept": "eng", "level": 5, "groups": ["a", "b"], "tags": [], "active": True, "ratio": 1.5, "neg": -2},
    "resource": {"owner": "usr_1", "size": 10, "name": "Report.PDF", "labels": ["x", "y"]},
    "env": {"ip": "10.1.2.3", "now": 1_800_000_000, "mfa": False},
    "action": "doc.read",
}


def ev(src: str, env=ENV):
    return expr.evaluate(expr.parse(src), env)


@pytest.mark.parametrize("src,expected", [
    ("subject.dept == 'eng'", True), ('subject.dept == "eng"', True), ("subject.dept != 'eng'", False),
    ("subject.level > 3 and subject.level <= 5", True), ("subject.level < 5 or subject.level >= 5", True),
    ("not (subject.level > 9)", True), ("!(subject.level > 9) && true", True), ("false || subject.active", True),
    ("'a' in subject.groups", True), ("'z' in subject.groups", False), ("subject.groups contains 'b'", True),
    ("'ng' in subject.dept", True), ("resource.name startswith 'Report'", True), ("resource.name endswith '.PDF'", True),
    ("lower(resource.name) == 'report.pdf'", True), ("upper(subject.dept) == 'ENG'", True),
    ("len(subject.groups) == 2", True), ("len(subject.tags) == 0", True), ("len(subject.nothing) == 0", True),
    ("has(subject.dept)", True), ("has(subject.nothing)", False), ("subject.nothing == null", True), ("subject.dept != null", True),
    ("subject.nothing > 3", False), ("subject.nothing in ['a']", False), ("subject.nothing contains 'a'", False),
    ("ip_in(env.ip, '10.0.0.0/8')", True), ("ip_in(env.ip, ['192.168.0.0/16', '10.1.0.0/16'])", True), ("ip_in(env.ip, '192.168.0.0/16')", False),
    ("ip_in('not-an-ip', '10.0.0.0/8')", False), ("ip_in(env.nothing, '10.0.0.0/8')", False),
    ("hour(env.now) >= 0 and hour(env.now) < 24", True), ("weekday(env.now) >= 0 and weekday(env.now) <= 6", True),
    ("subject.neg == -2", True), ("subject.level == 5.0", True), ("subject.ratio == 1.5", True), ("subject.ratio > -1", True),
    ("action == 'doc.read'", True), ("true == 1", False), ("1 == true", False), ("subject.active == true", True),
    ("[1, 2, 3]", [1, 2, 3]), ("subject.level in [1, 5]", True), ("resource.size in [1, 2]", False),
    ("env.mfa", False), ("subject.dept", "eng"), ("subject.a.b.c == null", True), ("subject.dept.x == null", True),
])
def test_semantics(src, expected):
    assert ev(src) == expected


@pytest.mark.parametrize("src", [
    "subject.level > 'x'", "subject.dept < 5", "subject.dept in 5", "5 contains 5", "subject.level startswith 'a'", "len(5)", "lower(5)",
    "hour('x')", "ip_in(5, '10.0.0.0/8')", "subject.dept and true", "not 'str'", "1 or 2", "true and 7",
])
def test_runtime_type_errors_raise_eval_error(src):
    with pytest.raises(expr.EvalError):
        ev(src)


@pytest.mark.parametrize("src", [
    "", "   ", "1 +", "(", ")", "a b", "subject..x", "subject.", "unknown.x", "__import__('os')", "open('x')",
    "lambda: 1", "x = 1", "subject.level == ", "== 1", "'unterminated", "'bad \\q escape'", "1 2", "[1, 2", "has(5)", "len()", "len(1, 2)",
    "nosuchfn(1)", "subject.level @ 3", "subject.level ** 2", "1; 2", "{}", "subject['x']", "a.b" * 3, "\x00", "subject.level == 1 trailing",
    "99999999999999999999", "((((" , "not", "and", "in", "subject in", "ip_in(1)",
])
def test_rejected_at_parse_time(src):
    with pytest.raises(ExpressionError):
        expr.parse(src)


def test_no_host_object_access():
    # attribute chains are plain dict lookups; dunder names are just missing keys
    assert ev("subject.__class__ == null")  # dunder names are just absent dictionary keys
    with pytest.raises(ExpressionError):
        expr.parse("subject.__class__.__mro__ == __builtins__")
    for root in ("__builtins__", "os", "env_", "globals"):
        with pytest.raises(ExpressionError):
            expr.parse(f"{root}.x")


def test_limits():
    with pytest.raises(ExpressionError):
        expr.parse("true " + "and true " * 400)  # node budget
    with pytest.raises(ExpressionError):
        expr.parse("(" * 40 + "true" + ")" * 40)  # depth
    with pytest.raises(ExpressionError):
        expr.parse("not " * 40 + "true")
    with pytest.raises(ExpressionError):
        expr.parse("x" * 3000)
    with pytest.raises(ExpressionError):
        expr.parse("'" + "a" * 300 + "'")
    with pytest.raises(ExpressionError):
        expr.parse("[" + ",".join(["1"] * 150) + "]")
    big = "[" + ",".join(["1"] * 99) + "]"
    assert len(ev(big)) == 99


def test_step_budget_bounds_evaluation():
    src = " and ".join(["subject.level == 5"] * 40)
    assert ev(src) is True  # within MAX_NODES and MAX_STEPS
    b = expr._Budget()
    b.steps = 2
    with pytest.raises(expr.EvalError):
        expr._eval(expr.parse("true and true and true and true"), ENV, b, None)


def test_tracks_env_now_usage():
    used = [False]
    expr.evaluate(expr.parse("hour(env.now) > 3"), ENV, now_used=used)
    assert used[0]
    used = [False]
    expr.evaluate(expr.parse("env.ip == 'x'"), ENV, now_used=used)
    assert not used[0]


def test_static_analysis_helpers():
    assert expr.paths(expr.parse("subject.x == resource.y and env.z in [action]")) == {("subject", "x"), ("resource", "y"), ("env", "z"), ("action",)}
    eq = expr.equality_constraints(expr.parse("resource.k == 'a' and subject.d == 3"))
    assert eq == {("resource", "k"): "a", ("subject", "d"): 3}
    assert expr.equality_constraints(expr.parse("resource.k == 'a' or resource.k == 'b'")) is None
    assert expr.equality_constraints(expr.parse("resource.k > 1")) is None
    assert expr.provably_disjoint(expr.parse("resource.k == 'a'"), expr.parse("resource.k == 'b'"))
    assert not expr.provably_disjoint(expr.parse("resource.k == 'a'"), expr.parse("resource.j == 'b'"))
    assert not expr.provably_disjoint(expr.parse("resource.k == 'a'"), expr.parse("resource.k > 'a'"))
    assert expr.provably_disjoint(expr.parse("resource.k == 'a' and resource.k == 'b'"), expr.parse("resource.z == 1"))


# ------------------------------------------------------------------ fuzzing and properties
ALPHABET = "subject.resource env.action ()[],.'\"=!<>&| 0123456789andornotinhas lenx_-\\\n"


@settings(max_examples=400, deadline=None)
@given(st.text(alphabet=ALPHABET, max_size=120))
def test_parser_never_raises_anything_but_expression_error(src):
    try:
        node = expr.parse(src)
    except ExpressionError:
        return
    try:
        expr.evaluate(node, ENV)
    except expr.EvalError:
        pass


@settings(max_examples=200, deadline=None)
@given(st.binary(max_size=80))
def test_parser_survives_arbitrary_bytes(raw):  # regression: str.isdigit() accepted '\u00b9' and int() crashed
    try:
        expr.parse(raw.decode("latin-1"))
    except ExpressionError:
        pass


_leaf = st.sampled_from(["true", "false", "null", "1", "2", "'a'", "subject.level", "subject.dept", "resource.size", "env.mfa", "subject.nothing"])


def _tree(depth):
    if depth == 0:
        return _leaf
    sub = _tree(depth - 1)
    return st.one_of(sub, st.builds("({} and {})".format, sub, sub), st.builds("({} or {})".format, sub, sub), st.builds("(not {})".format, sub),
                     st.builds("({} == {})".format, sub, sub), st.builds("({} < {})".format, sub, sub))


@settings(max_examples=300, deadline=None)
@given(_tree(3))
def test_evaluation_is_deterministic_and_total(src):
    node = expr.parse(src)
    outcomes = []
    for _ in range(2):
        try:
            outcomes.append(("ok", expr.evaluate(node, ENV)))
        except expr.EvalError as exc:
            outcomes.append(("err", str(exc)))
    assert outcomes[0] == outcomes[1]


@settings(max_examples=200, deadline=None)
@given(st.lists(st.sampled_from(["subject.level == 5", "resource.size > 1", "env.mfa", "subject.nothing == null", "false"]), min_size=1, max_size=6))
def test_de_morgan_holds(parts):
    a = " and ".join(parts)
    neg_a = "not (" + a + ")"
    neg_or = " or ".join(f"not ({p})" for p in parts)
    assert ev(neg_a) == ev(neg_or)

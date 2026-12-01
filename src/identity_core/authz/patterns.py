"""Action and resource names, wildcard patterns, and exact coverage/overlap reasoning."""

from __future__ import annotations

import re

from ..errors import ValidationError

ACTION_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$")
TYPE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.\-@/]{1,200}$")
MAX_NAME = 128


def check_action(action: object) -> str:
    if not isinstance(action, str) or len(action) > MAX_NAME or not ACTION_RE.match(action):
        raise ValidationError("invalid action name", code="invalid_action")
    return action


def check_action_pattern(pattern: object) -> str:
    if pattern == "*":
        return "*"
    if isinstance(pattern, str) and pattern.endswith(".*") and len(pattern) <= MAX_NAME and ACTION_RE.match(pattern[:-2]):
        return pattern
    return check_action(pattern)


def split_ref(ref: object) -> tuple[str, str]:
    if not isinstance(ref, str) or ":" not in ref or len(ref) > 300:
        raise ValidationError("invalid resource reference", code="invalid_resource")
    t, _, i = ref.partition(":")
    if not TYPE_RE.match(t) or not ID_RE.match(i):
        raise ValidationError("invalid resource reference", code="invalid_resource")
    return t, i


def check_ref(ref: object) -> str:
    split_ref(ref)
    return ref  # type: ignore[return-value]


def check_resource_pattern(pattern: object) -> str:
    if pattern == "*":
        return "*"
    if isinstance(pattern, str) and pattern.endswith(":*") and TYPE_RE.match(pattern[:-2]):
        return pattern
    return check_ref(pattern)


def action_matches(pattern: str, action: str) -> bool:
    if pattern == "*":
        return True
    if pattern.endswith(".*"):
        prefix = pattern[:-2]
        return action.startswith(prefix + ".")
    return pattern == action


def resource_matches(pattern: str, ref: str) -> bool:
    if pattern == "*":
        return True
    if pattern.endswith(":*"):
        return ref.startswith(pattern[:-1])
    return pattern == ref


def action_covers(p: str, q: str) -> bool:
    """True if every action matched by pattern q is matched by pattern p."""
    if p == "*":
        return True
    if p.endswith(".*"):
        if q == "*":
            return False
        if q.endswith(".*"):
            return q[:-2] == p[:-2] or q[:-2].startswith(p[:-2] + ".")
        return q.startswith(p[:-2] + ".")
    return p == q


def resource_covers(p: str, q: str) -> bool:
    if p == "*":
        return True
    if p.endswith(":*"):
        if q == "*":
            return False
        return q.startswith(p[:-1])
    return p == q


def overlap(cover, p: str, q: str) -> bool:
    return cover(p, q) or cover(q, p)


def subject_selector_matches(selector: str, subject: str, kind: str, groups: frozenset[str]) -> bool:
    if selector == "*":
        return True
    if selector in ("kind:user", "kind:service"):
        return selector[5:] == kind
    return selector == subject or selector in groups

"""Tenant administration API (`/v1/orgs/{org}/...`), self-service (`/v1/me/...`) and operator API (`/v1/operator/...`).

Every tenant route first binds the path organization to the caller's own (anything else is a 404 identical to a
missing organization), then requires a specific permission on that organization through the authorizer, so the
same RBAC / ABAC / ReBAC engine that protects customer resources also protects the administration surface.
"""

from __future__ import annotations

from typing import Any

from ..authz.repo import ApprovalGrant
from ..errors import ApprovalRequired, NotFound, ValidationError
from .framework import Ctx
from .routes import REGISTRY as R

O = "/v1/orgs/{org}"  # noqa: E741


def _me(ctx: Ctx) -> tuple[str, str]:
    if ctx.who is None:
        raise AssertionError("internal invariant violated")
    return ctx.who.org_id, ctx.who.principal_id


def _page(items: list, key: str = "items") -> dict:
    return {key: items, "count": len(items)}


# ================================================================== self service
@R.add("GET", "/v1/me")
def me(ctx: Ctx) -> Any:
    org, pid = _me(ctx)
    who = ctx.who
    if who is None:
        raise AssertionError("internal invariant violated")
    p = ctx.core.principals.get(org, pid)
    return {"principal": p, "session_id": who.session_id, "scopes": sorted(who.scopes), "amr": list(who.amr), "mfa": who.mfa,
            "token_expires_at": who.claims["exp"]}


@R.add("GET", "/v1/me/sessions")
def my_sessions(ctx: Ctx) -> Any:
    org, pid = _me(ctx)
    return _page(ctx.core.sessions.inspect(org, principal_id=pid, state="active", limit=ctx.limit(100)))


@R.add("DELETE", "/v1/me/sessions/{id}")
def kill_my_session(ctx: Ctx) -> Any:
    org, pid = _me(ctx)
    mine = {s["id"] for s in ctx.core.sessions.inspect(org, principal_id=pid, state=None, limit=500)}
    if ctx.params["id"] not in mine:
        raise NotFound("session not found")
    ctx.core.sessions.kill(org, ctx.params["id"], actor=pid, reason="user_revoked")
    return 204, None


@R.add("POST", "/v1/me/password", body="json", limit="auth")
def change_password(ctx: Ctx) -> Any:
    org, pid = _me(ctx)
    who = ctx.who
    if not (who is not None and who.session_id):
        raise AssertionError("internal invariant violated")
    ctx.only("old_password", "new_password")
    ts = ctx.core.auth.change_password_rotating_session(org, pid, who.session_id, ctx.field("old_password", str), ctx.field("new_password", str), ip=ctx.req.ip)
    return ts.to_dict()  # every other session was revoked; this is the caller's new one


@R.add("POST", "/v1/me/mfa/enroll", limit="auth")
def mfa_enroll(ctx: Ctx) -> Any:
    org, pid = _me(ctx)
    return ctx.core.mfa.begin_enrollment(org, pid)


@R.add("POST", "/v1/me/mfa/confirm", body="json", limit="auth")
def mfa_confirm(ctx: Ctx) -> Any:
    org, pid = _me(ctx)
    ctx.only("code")
    return {"recovery_codes": ctx.core.mfa.confirm_enrollment(org, pid, ctx.field("code", str))}


@R.add("POST", "/v1/me/authz/check", body="json")
def my_check(ctx: Ctx) -> Any:
    """Any authenticated caller may ask what they themselves may do. Asking about someone else needs org.authz.check."""
    org, pid = _me(ctx)
    b = ctx.only("action", "resource", "context", "at_least")
    d = ctx.core.authorizer.check(org, pid, ctx.field("action", str), ctx.field("resource", str), b.get("context"), at_least=b.get("at_least"))
    return d.to_dict(explain=False)


# ================================================================== organization
@R.add("GET", O)
def org_get(ctx: Ctx) -> Any:
    return ctx.core.orgs.get(ctx.org_id)  # type: ignore[arg-type]


# ================================================================== users and services
@R.add("GET", O + "/users")
def users_list(ctx: Ctx) -> Any:
    ctx.require("org.users.read")
    r = ctx.req
    return _page(ctx.core.principals.list(ctx.org_id, kind=r.q1("kind"), state=r.q1("state"), after=r.q1("after") or "", limit=ctx.limit(100)))  # type: ignore[arg-type]


@R.add("POST", O + "/users", body="json")
def users_create(ctx: Ctx) -> Any:
    ctx.require("org.users.create")
    ctx.only("username", "password", "email", "display_name", "attrs", "invite")
    u = ctx.core.principals.create_user(ctx.org_id, ctx.field("username", str), password=ctx.field("password", str, required=False),  # type: ignore[arg-type]
                                        email=ctx.field("email", str, required=False), display_name=ctx.field("display_name", str, required=False, default=""),
                                        attrs=ctx.field("attrs", dict, required=False), actor=ctx.who.principal_id)  # type: ignore[union-attr]
    if ctx.field("invite", bool, required=False, default=False):
        ctx.core.recovery.invite(ctx.org_id, u["id"], actor=ctx.who.principal_id, ip=ctx.req.ip)  # type: ignore[arg-type,union-attr]
    return 201, u


@R.add("GET", O + "/users/{id}")
def users_get(ctx: Ctx) -> Any:
    ctx.require("org.users.read")
    return ctx.core.principals.get(ctx.org_id, ctx.params["id"])  # type: ignore[arg-type]


@R.add("PATCH", O + "/users/{id}", body="json")
def users_update(ctx: Ctx) -> Any:
    ctx.require("org.users.update")
    ctx.only("display_name", "email", "attrs")
    return ctx.core.principals.update(ctx.org_id, ctx.params["id"], display_name=ctx.field("display_name", str, required=False),  # type: ignore[arg-type]
                                      email=ctx.field("email", str, required=False), attrs=ctx.field("attrs", dict, required=False),
                                      actor=ctx.who.principal_id)  # type: ignore[union-attr]


@R.add("POST", O + "/users/{id}/state", body="json")
def users_state(ctx: Ctx) -> Any:
    ctx.require("org.users.state")
    ctx.only("state", "reason")
    state = ctx.field("state", str)
    if state == "deleted":
        raise ApprovalRequired("deleting an account requires an approved change request", details={"change": "delete_principal"})
    return ctx.core.principals.transition(ctx.org_id, ctx.params["id"], state, actor=ctx.who.principal_id,  # type: ignore[arg-type,union-attr]
                                          reason=ctx.field("reason", str, required=False, default="")[:200])


@R.add("POST", O + "/users/{id}/invite")
def users_invite(ctx: Ctx) -> Any:
    ctx.require("org.users.update")
    ctx.core.recovery.invite(ctx.org_id, ctx.params["id"], actor=ctx.who.principal_id, ip=ctx.req.ip)  # type: ignore[arg-type,union-attr]
    return 202, {"status": "accepted"}


@R.add("POST", O + "/users/{id}/sessions/kill-all")
def users_kill_sessions(ctx: Ctx) -> Any:
    ctx.require("org.sessions.kill")
    return {"revoked": ctx.core.sessions.kill_all(ctx.org_id, ctx.params["id"], actor=ctx.who.principal_id)}  # type: ignore[arg-type,union-attr]


@R.add("POST", O + "/services", body="json")
def services_create(ctx: Ctx) -> Any:
    ctx.require("org.users.create")
    ctx.only("name", "attrs")
    svc, secret = ctx.core.principals.create_service(ctx.org_id, ctx.field("name", str), attrs=ctx.field("attrs", dict, required=False),  # type: ignore[arg-type]
                                                     actor=ctx.who.principal_id)  # type: ignore[union-attr]
    return 201, {"service": svc, "client_secret": secret}  # the secret is shown exactly once


@R.add("POST", O + "/services/{id}/secrets", body="json", optional_body=True)
def services_add_secret(ctx: Ctx) -> Any:
    ctx.require("org.users.update")
    ctx.only("ttl_seconds")
    ttl = ctx.field("ttl_seconds", (int, float), required=False)
    return 201, {"client_secret": ctx.core.principals.add_service_secret(ctx.org_id, ctx.params["id"], ttl=ttl, actor=ctx.who.principal_id)}  # type: ignore[arg-type,union-attr]


@R.add("DELETE", O + "/services/{id}/secrets/{secret_id}")
def services_revoke_secret(ctx: Ctx) -> Any:
    ctx.require("org.users.update")
    ctx.core.principals.revoke_service_secret(ctx.org_id, ctx.params["id"], ctx.params["secret_id"], actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]
    return 204, None


# ================================================================== groups
@R.add("GET", O + "/groups")
def groups_list(ctx: Ctx) -> Any:
    ctx.require("org.groups.read")
    return _page(ctx.core.groups.list(ctx.org_id, limit=ctx.limit(200, 1000)))  # type: ignore[arg-type]


@R.add("POST", O + "/groups", body="json")
def groups_create(ctx: Ctx) -> Any:
    ctx.require("org.groups.create")
    ctx.only("name", "description", "attrs")
    return 201, ctx.core.groups.create(ctx.org_id, ctx.field("name", str), description=ctx.field("description", str, required=False, default=""),  # type: ignore[arg-type]
                                       attrs=ctx.field("attrs", dict, required=False), actor=ctx.who.principal_id)  # type: ignore[union-attr]


@R.add("GET", O + "/groups/{id}")
def groups_get(ctx: Ctx) -> Any:
    ctx.require("org.groups.read")
    return ctx.core.groups.get(ctx.org_id, ctx.params["id"])  # type: ignore[arg-type]


@R.add("PATCH", O + "/groups/{id}", body="json")
def groups_rename(ctx: Ctx) -> Any:
    ctx.require("org.groups.update")
    ctx.only("name")
    return ctx.core.groups.rename(ctx.org_id, ctx.params["id"], ctx.field("name", str), actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]


@R.add("DELETE", O + "/groups/{id}")
def groups_delete(ctx: Ctx) -> Any:
    ctx.require("org.groups.delete")
    ctx.core.groups.delete(ctx.org_id, ctx.params["id"], actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]
    return 204, None


@R.add("GET", O + "/groups/{id}/members")
def members_list(ctx: Ctx) -> Any:
    ctx.require("org.members.read")
    return _page(ctx.core.groups.members(ctx.org_id, ctx.params["id"], include_removed=ctx.req.q1("include_removed") == "true"))  # type: ignore[arg-type]


@R.add("POST", O + "/groups/{id}/members", body="json")
def members_add(ctx: Ctx) -> Any:
    ctx.require("org.members.add")
    ctx.only("member_id", "expires_at", "invite")
    return 201, ctx.core.groups.add_member(ctx.org_id, ctx.params["id"], ctx.field("member_id", str), expires_at=ctx.field("expires_at", (int, float), required=False),  # type: ignore[arg-type]
                                           invite=ctx.field("invite", bool, required=False, default=False), actor=ctx.who.principal_id)  # type: ignore[union-attr]


@R.add("POST", O + "/groups/{id}/members/{member}/state", body="json")
def members_state(ctx: Ctx) -> Any:
    ctx.require("org.members.update")
    ctx.only("state")
    return ctx.core.groups.set_member_state(ctx.org_id, ctx.params["id"], ctx.params["member"], ctx.field("state", str), actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]


@R.add("DELETE", O + "/groups/{id}/members/{member}")
def members_remove(ctx: Ctx) -> Any:
    ctx.require("org.members.remove")
    ctx.core.groups.remove_member(ctx.org_id, ctx.params["id"], ctx.params["member"], actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]
    return 204, None


# ================================================================== roles, assignments, resources, relationships
@R.add("GET", O + "/roles")
def roles_list(ctx: Ctx) -> Any:
    ctx.require("org.roles.read")
    return _page(ctx.core.authz_repo.list_roles(ctx.org_id))  # type: ignore[arg-type]


@R.add("POST", O + "/roles", body="json")
def roles_create(ctx: Ctx) -> Any:
    ctx.require("org.roles.create")
    ctx.only("name", "permissions", "sensitive")
    return 201, ctx.core.authz_repo.create_role(ctx.org_id, ctx.field("name", str), ctx.field("permissions", list),  # type: ignore[arg-type]
                                                sensitive=ctx.field("sensitive", bool, required=False, default=False), actor=ctx.who.principal_id)  # type: ignore[union-attr]


@R.add("GET", O + "/roles/{id}")
def roles_get(ctx: Ctx) -> Any:
    ctx.require("org.roles.read")
    return ctx.core.authz_repo.get_role(ctx.org_id, ctx.params["id"])  # type: ignore[arg-type]


@R.add("PATCH", O + "/roles/{id}", body="json")
def roles_update(ctx: Ctx) -> Any:
    ctx.require("org.roles.update")
    ctx.only("permissions", "sensitive")
    # changing a sensitive role raises ApprovalRequired inside the repository: the capability is never available here
    return ctx.core.authz_repo.update_role(ctx.org_id, ctx.params["id"], permissions=ctx.field("permissions", list, required=False),  # type: ignore[arg-type]
                                           sensitive=ctx.field("sensitive", bool, required=False), actor=ctx.who.principal_id)  # type: ignore[union-attr]


@R.add("DELETE", O + "/roles/{id}")
def roles_delete(ctx: Ctx) -> Any:
    ctx.require("org.roles.delete")
    ctx.core.authz_repo.delete_role(ctx.org_id, ctx.params["id"], actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]
    return 204, None


@R.add("GET", O + "/assignments")
def assignments_list(ctx: Ctx) -> Any:
    ctx.require("org.roles.read")
    return _page(ctx.core.authz_repo.list_assignments(ctx.org_id, ctx.req.q1("subject")))  # type: ignore[arg-type]


@R.add("POST", O + "/assignments", body="json")
def assignments_create(ctx: Ctx) -> Any:
    ctx.require("org.roles.assign")
    ctx.only("subject", "role", "scope", "effect", "not_before", "expires_at")
    return 201, ctx.core.authz_repo.assign_role(ctx.org_id, ctx.field("subject", str), ctx.field("role", str), scope=ctx.field("scope", str, required=False, default=""),  # type: ignore[arg-type]
                                                effect=ctx.field("effect", str, required=False, default="allow"), not_before=ctx.field("not_before", (int, float), required=False),
                                                expires_at=ctx.field("expires_at", (int, float), required=False), actor=ctx.who.principal_id)  # type: ignore[union-attr]


@R.add("DELETE", O + "/assignments/{id}")
def assignments_delete(ctx: Ctx) -> Any:
    ctx.require("org.roles.assign")
    ctx.core.authz_repo.revoke_assignment(ctx.org_id, ctx.params["id"], actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]
    return 204, None


@R.add("GET", O + "/resources")
def resources_list(ctx: Ctx) -> Any:
    ctx.require("org.resources.read")
    return _page(ctx.core.authz_repo.list_resources(ctx.org_id, parent_ref=ctx.req.q1("parent"), limit=ctx.limit(200, 1000)))  # type: ignore[arg-type]


@R.add("POST", O + "/resources", body="json")
def resources_put(ctx: Ctx) -> Any:
    ctx.require("org.resources.write")
    ctx.only("ref", "parent", "attrs")
    return ctx.core.authz_repo.put_resource(ctx.org_id, ctx.field("ref", str), parent_ref=ctx.field("parent", str, required=False),  # type: ignore[arg-type]
                                            attrs=ctx.field("attrs", dict, required=False), actor=ctx.who.principal_id)  # type: ignore[union-attr]


@R.add("DELETE", O + "/resources")
def resources_delete(ctx: Ctx) -> Any:
    ctx.require("org.resources.write")
    ref = ctx.req.q1("ref")
    if ref is None:
        raise ValidationError("ref query parameter is required")
    ctx.core.authz_repo.delete_resource(ctx.org_id, ref, actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]
    return 204, None


@R.add("GET", O + "/tuples")
def tuples_list(ctx: Ctx) -> Any:
    ctx.require("org.tuples.read")
    return _page(ctx.core.authz_repo.list_tuples(ctx.org_id, obj=ctx.req.q1("object"), limit=ctx.limit(500, 1000)))  # type: ignore[arg-type]


@R.add("POST", O + "/tuples/write", body="json")
def tuples_write(ctx: Ctx) -> Any:
    ctx.require("org.tuples.write")
    ctx.only("writes", "deletes")
    return ctx.core.authz_repo.write_tuples(ctx.org_id, writes=ctx.field("writes", list, required=False), deletes=ctx.field("deletes", list, required=False),  # type: ignore[arg-type]
                                            actor=ctx.who.principal_id)  # type: ignore[union-attr]


@R.add("PUT", O + "/namespaces", body="json")
def namespaces_put(ctx: Ctx) -> Any:
    ctx.require("org.tuples.write")
    return ctx.core.authz_repo.put_namespace(ctx.org_id, ctx.obj(), actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]


@R.add("GET", O + "/namespaces")
def namespaces_list(ctx: Ctx) -> Any:
    ctx.require("org.tuples.read")
    return _page(ctx.core.authz_repo.list_namespaces(ctx.org_id))  # type: ignore[arg-type]


@R.add("GET", O + "/namespaces/{name}")
def namespaces_get(ctx: Ctx) -> Any:
    ctx.require("org.tuples.read")
    return ctx.core.authz_repo.get_namespace(ctx.org_id, ctx.params["name"])  # type: ignore[arg-type]


@R.add("GET", O + "/policies")
def policies_list(ctx: Ctx) -> Any:
    ctx.require("org.policy.read")
    return _page(ctx.core.authz_repo.list_policies(ctx.org_id))  # type: ignore[arg-type]


@R.add("POST", O + "/policies", body="json")
def policies_put(ctx: Ctx) -> Any:
    """Stores a new immutable version. Activation is a sensitive change and goes through /approvals."""
    ctx.require("org.policy.write")
    ctx.only("name", "document", "note", "legacy")
    put = ctx.core.authz_repo.put_legacy_policy if ctx.field("legacy", bool, required=False, default=False) else ctx.core.authz_repo.put_policy
    return 201, put(ctx.org_id, ctx.field("name", str), ctx.field("document", dict), note=ctx.field("note", str, required=False, default=""),  # type: ignore[arg-type]
                    actor=ctx.who.principal_id)  # type: ignore[union-attr]


@R.add("GET", O + "/policies/analyze")
def policies_analyze(ctx: Ctx) -> Any:
    ctx.require("org.policy.read")
    return _page(ctx.core.authz_repo.analyze(ctx.org_id), "findings")  # type: ignore[arg-type]


@R.add("GET", O + "/policies/{name}")
def policies_get(ctx: Ctx) -> Any:
    ctx.require("org.policy.read")
    v = ctx.req.q1("version")
    if v is not None and not v.isdigit():
        raise ValidationError("version must be an integer")
    return ctx.core.authz_repo.get_policy(ctx.org_id, ctx.params["name"], int(v) if v else None)  # type: ignore[arg-type]


@R.add("POST", O + "/policies/{name}/migrate", body="json", optional_body=True)
def policies_migrate(ctx: Ctx) -> Any:
    ctx.require("org.policy.write")
    ctx.only("version", "dry_run")
    return ctx.core.authz_repo.migrate_policy(ctx.org_id, ctx.params["name"], ctx.field("version", int), dry_run=ctx.field("dry_run", bool, required=False, default=False),  # type: ignore[arg-type]
                                              actor=ctx.who.principal_id)  # type: ignore[union-attr]


@R.add("GET", O + "/delegations")
def delegations_list(ctx: Ctx) -> Any:
    ctx.require("org.delegations.read")
    return _page(ctx.core.authz_repo.list_delegations(ctx.org_id, principal=ctx.req.q1("principal")))  # type: ignore[arg-type]


@R.add("POST", O + "/delegations", body="json")
def delegations_create(ctx: Ctx) -> Any:
    """A caller may delegate their own permissions to someone else without any admin right; delegating for another needs org.delegations.write."""
    ctx.only("delegator", "delegatee", "actions", "scope", "ttl_seconds", "redelegate")
    if ctx.who is None:
        raise AssertionError("internal invariant violated")
    delegator = ctx.field("delegator", str, required=False, default=ctx.who.principal_id)
    if delegator != ctx.who.principal_id:
        ctx.require("org.delegations.write")
    return 201, ctx.core.authz_repo.delegate(ctx.org_id, delegator, ctx.field("delegatee", str), ctx.field("actions", list), ctx.field("scope", str),  # type: ignore[arg-type]
                                             ttl_seconds=ctx.field("ttl_seconds", (int, float)), redelegate=ctx.field("redelegate", bool, required=False, default=False),
                                             actor=ctx.who.principal_id)


@R.add("DELETE", O + "/delegations/{id}")
def delegations_revoke(ctx: Ctx) -> Any:
    ctx.require("org.delegations.write")
    ctx.core.authz_repo.revoke_delegation(ctx.org_id, ctx.params["id"], actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]
    return 204, None


# ================================================================== authorization queries
@R.add("POST", O + "/authz/check", body="json")
def authz_check(ctx: Ctx) -> Any:
    ctx.only("subject", "action", "resource", "context", "at_least")
    if ctx.who is None:
        raise AssertionError("internal invariant violated")
    subject = ctx.field("subject", str, required=False, default=ctx.who.principal_id)
    if subject != ctx.who.principal_id:
        ctx.require("org.authz.check")
    d = ctx.core.authorizer.check(ctx.org_id, subject, ctx.field("action", str), ctx.field("resource", str), ctx.obj().get("context"),  # type: ignore[arg-type]
                                  at_least=ctx.obj().get("at_least"))
    return d.to_dict(explain=True)


@R.add("POST", O + "/authz/check-many", body="json")
def authz_check_many(ctx: Ctx) -> Any:
    ctx.require("org.authz.check")
    ctx.only("queries", "at_least")
    ds = ctx.core.authorizer.check_many(ctx.org_id, ctx.field("queries", list), at_least=ctx.obj().get("at_least"))  # type: ignore[arg-type]
    return {"decisions": [d.to_dict(explain=False) for d in ds]}


@R.add("POST", O + "/authz/expand", body="json")
def authz_expand(ctx: Ctx) -> Any:
    ctx.require("org.policy.read")
    ctx.only("object", "relation", "max_depth")
    return ctx.core.authorizer.expand(ctx.org_id, ctx.field("object", str), ctx.field("relation", str), max_depth=ctx.field("max_depth", int, required=False, default=8))  # type: ignore[arg-type]


@R.add("POST", O + "/authz/simulate", body="json")
def authz_simulate(ctx: Ctx) -> Any:
    ctx.require("org.policy.read")
    ctx.only("changes", "queries")
    return ctx.core.authorizer.simulate(ctx.org_id, ctx.field("changes", list), ctx.field("queries", list))  # type: ignore[arg-type]


# ================================================================== sessions, audit, events
@R.add("GET", O + "/sessions")
def sessions_list(ctx: Ctx) -> Any:
    ctx.require("org.sessions.read")
    r = ctx.req
    return _page(ctx.core.sessions.inspect(ctx.org_id, principal_id=r.q1("principal"), state=r.q1("state") or "active", limit=ctx.limit(100)))  # type: ignore[arg-type]


@R.add("DELETE", O + "/sessions/{id}")
def sessions_kill(ctx: Ctx) -> Any:
    ctx.require("org.sessions.kill")
    ctx.core.sessions.kill(ctx.org_id, ctx.params["id"], actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]
    return 204, None


@R.add("GET", O + "/audit")
def audit_query(ctx: Ctx) -> Any:
    ctx.require("org.audit.read")
    after = ctx.req.q1("after") or "0"
    if not after.isdigit():
        raise ValidationError("after must be an integer")
    return _page(ctx.core.audit.query(ctx.org_id, after_seq=int(after), limit=ctx.limit(100, 1000), action_prefix=ctx.req.q1("action_prefix")))  # type: ignore[arg-type]


@R.add("GET", O + "/audit/verify")
def audit_verify(ctx: Ctx) -> Any:
    ctx.require("org.audit.read")
    r = ctx.core.audit.verify(ctx.org_id)  # type: ignore[arg-type]
    return {"ok": r.ok, "count": r.count, "head": r.head, "bad_seq": r.bad_seq, "reason": r.reason}


@R.add("GET", O + "/events")
def events_query(ctx: Ctx) -> Any:
    ctx.require("org.events.read")
    since = ctx.req.q1("since")
    try:
        since_f = float(since) if since else None
    except ValueError as exc:
        raise ValidationError("since must be a number") from exc
    return _page(ctx.core.events.query(ctx.org_id, kind=ctx.req.q1("kind"), since=since_f, min_severity=ctx.req.q1("min_severity"), limit=ctx.limit(100, 1000)))  # type: ignore[arg-type]


@R.add("GET", O + "/events/summary")
def events_summary(ctx: Ctx) -> Any:
    ctx.require("org.events.read")
    return ctx.core.events.summary(ctx.org_id)  # type: ignore[arg-type]


# ================================================================== approvals
@R.add("GET", O + "/approvals")
def approvals_list(ctx: Ctx) -> Any:
    ctx.require("org.approvals.read")
    return _page(ctx.core.approvals.list(ctx.org_id, state=ctx.req.q1("state"), limit=ctx.limit(100)))  # type: ignore[arg-type]


@R.add("POST", O + "/approvals", body="json")
def approvals_request(ctx: Ctx) -> Any:
    ctx.require("org.approvals.request")
    ctx.only("kind", "payload", "required")
    return 201, ctx.core.approvals.request(ctx.org_id, ctx.field("kind", str), ctx.field("payload", dict), requested_by=ctx.who.principal_id,  # type: ignore[arg-type,union-attr]
                                           required=ctx.obj().get("required"))


@R.add("GET", O + "/approvals/{id}")
def approvals_get(ctx: Ctx) -> Any:
    ctx.require("org.approvals.read")
    return ctx.core.approvals.get(ctx.org_id, ctx.params["id"])  # type: ignore[arg-type]


@R.add("POST", O + "/approvals/{id}/decision", body="json")
def approvals_decide(ctx: Ctx) -> Any:
    # No require() here on purpose: the service enforces org.approvals.approve itself, records the denial as a security
    # event, and also forbids self-approval. The caller identity comes only from the verified token.
    ctx.only("decision", "reason")
    return ctx.core.approvals.decide(ctx.org_id, ctx.params["id"], ctx.who.principal_id, ctx.field("decision", str),  # type: ignore[arg-type,union-attr]
                                     reason=ctx.field("reason", str, required=False, default=""))


@R.add("POST", O + "/approvals/{id}/cancel")
def approvals_cancel(ctx: Ctx) -> Any:
    return ctx.core.approvals.cancel(ctx.org_id, ctx.params["id"], actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]


# ================================================================== OAuth clients, federation, provisioning
@R.add("GET", O + "/oauth/clients")
def clients_list(ctx: Ctx) -> Any:
    ctx.require("org.clients.read")
    return _page(ctx.core.oauth.list_clients(ctx.org_id))  # type: ignore[arg-type]


@R.add("POST", O + "/oauth/clients", body="json")
def clients_register(ctx: Ctx) -> Any:
    ctx.require("org.clients.write")
    ctx.only("name", "kind", "redirect_uris", "scopes")
    return 201, ctx.core.oauth.register_client(ctx.org_id, ctx.field("name", str), kind=ctx.field("kind", str), redirect_uris=ctx.field("redirect_uris", list, required=False),  # type: ignore[arg-type]
                                               scopes=ctx.field("scopes", list, required=False), actor=ctx.who.principal_id)  # type: ignore[union-attr]


@R.add("POST", O + "/oauth/clients/{id}/state", body="json")
def clients_state(ctx: Ctx) -> Any:
    ctx.require("org.clients.write")
    ctx.only("state")
    ctx.core.oauth.set_client_state(ctx.org_id, ctx.params["id"], ctx.field("state", str), actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]
    return 204, None


@R.add("GET", O + "/federation/providers")
def providers_list(ctx: Ctx) -> Any:
    ctx.require("org.federation.read")
    return _page(ctx.core.federation.list_providers(ctx.org_id))  # type: ignore[arg-type]


@R.add("POST", O + "/federation/providers", body="json")
def providers_register(ctx: Ctx) -> Any:
    ctx.require("org.federation.write")
    ctx.only("name", "issuer", "client_id", "redirect_uri", "authorization_endpoint", "token_endpoint", "client_secret", "jwks_uri", "jwks", "scopes",
             "allowed_algs", "token_auth", "subject_claim", "username_claim", "email_claim", "name_claim", "jit", "link_by_verified_email",
             "allowed_email_domains")
    b = dict(ctx.obj())
    name = ctx.field("name", str)
    del b["name"]
    return 201, ctx.core.federation.register_provider(ctx.org_id, name, actor=ctx.who.principal_id, **b)  # type: ignore[arg-type,union-attr]


@R.add("POST", O + "/federation/providers/{name}/state", body="json")
def providers_state(ctx: Ctx) -> Any:
    ctx.require("org.federation.write")
    ctx.only("state")
    ctx.core.federation.set_provider_state(ctx.org_id, ctx.params["name"], ctx.field("state", str), actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]
    return 204, None


@R.add("GET", O + "/federation/links")
def links_list(ctx: Ctx) -> Any:
    ctx.require("org.federation.read")
    return _page(ctx.core.federation.links(ctx.org_id, principal_id=ctx.req.q1("principal")))  # type: ignore[arg-type]


@R.add("POST", O + "/federation/links", body="json")
def links_create(ctx: Ctx) -> Any:
    ctx.require("org.federation.write")
    ctx.only("provider", "subject", "principal_id")
    ctx.core.federation.link(ctx.org_id, ctx.field("provider", str), ctx.field("subject", str), ctx.field("principal_id", str), actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]
    return 201, {"status": "linked"}


@R.add("DELETE", O + "/federation/links")
def links_delete(ctx: Ctx) -> Any:
    ctx.require("org.federation.write")
    prov, sub = ctx.req.q1("provider"), ctx.req.q1("subject")
    if not prov or not sub:
        raise ValidationError("provider and subject query parameters are required")
    ctx.core.federation.unlink(ctx.org_id, prov, sub, actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]
    return 204, None


@R.add("GET", O + "/provisioning/tokens")
def prov_list(ctx: Ctx) -> Any:
    ctx.require("org.provisioning.read")
    return _page(ctx.core.scim.list_tokens(ctx.org_id))  # type: ignore[arg-type]


@R.add("POST", O + "/provisioning/tokens", body="json")
def prov_create(ctx: Ctx) -> Any:
    ctx.require("org.provisioning.write")
    ctx.only("name", "provider")
    return 201, ctx.core.scim.create_token(ctx.org_id, ctx.field("name", str), provider=ctx.field("provider", str, required=False), actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]


@R.add("DELETE", O + "/provisioning/tokens/{id}")
def prov_revoke(ctx: Ctx) -> Any:
    ctx.require("org.provisioning.write")
    ctx.core.scim.revoke_token(ctx.org_id, ctx.params["id"], actor=ctx.who.principal_id)  # type: ignore[arg-type,union-attr]
    return 204, None


# ================================================================== operator API (separate credential, no tenant access)
OP = "/v1/operator"


@R.add("GET", OP + "/orgs", auth="operator")
def op_orgs(ctx: Ctx) -> Any:
    return _page(ctx.core.orgs.list(parent_id=ctx.req.q1("parent"), limit=ctx.limit(100)))


@R.add("POST", OP + "/orgs", auth="operator", body="json")
def op_org_create(ctx: Ctx) -> Any:
    """Create an organization and, optionally, its first administrator (the bootstrap is an operator act and is audited as such)."""
    ctx.only("slug", "name", "parent_id", "admin")
    core = ctx.core
    admin = ctx.field("admin", dict, required=False)
    if admin is not None and set(admin) - {"username", "password", "email"}:
        raise ValidationError("admin accepts username, password and email")
    with core.db.tx():  # one transaction: a rejected administrator must not leave a half-created organization behind
        org = core.orgs.create(ctx.field("slug", str), ctx.field("name", str), parent_id=ctx.field("parent_id", str, required=False), actor="operator")
        out: dict[str, Any] = {"organization": org}
        if admin is not None:
            u = core.principals.create_user(org["id"], admin.get("username"), password=admin.get("password"), email=admin.get("email"), actor="operator")  # type: ignore[arg-type]
            core.authz_repo.assign_role(org["id"], u["id"], "org_admin", actor="operator", approved=ApprovalGrant("operator-bootstrap"))
            out["admin"] = u
    return 201, out


@R.add("GET", OP + "/orgs/{ref}", auth="operator")
def op_org_get(ctx: Ctx) -> Any:
    return ctx.core.orgs.get(ctx.params["ref"])


@R.add("POST", OP + "/orgs/{ref}/state", auth="operator", body="json")
def op_org_state(ctx: Ctx) -> Any:
    ctx.only("state")
    org = ctx.core.orgs.get(ctx.params["ref"])
    return ctx.core.orgs.set_state(org["id"], ctx.field("state", str))


@R.add("GET", OP + "/keys", auth="operator")
def op_keys(ctx: Ctx) -> Any:
    return _page([{"kid": r.kid, "alg": r.alg, "state": r.state, "created_at": r.created_at, "verify_until": r.verify_until} for r in ctx.core.keyring.records()])


@R.add("POST", OP + "/keys/stage", auth="operator", body="json", optional_body=True)
def op_key_stage(ctx: Ctx) -> Any:
    ctx.only("alg")
    return 201, {"kid": ctx.core.keyring.stage_next(ctx.field("alg", str, required=False))}


@R.add("POST", OP + "/keys/rotate", auth="operator", body="json", optional_body=True)
def op_key_rotate(ctx: Ctx) -> Any:
    ctx.only("overlap_seconds", "alg")
    new, old = ctx.core.keyring.rotate(overlap_seconds=ctx.field("overlap_seconds", (int, float), required=False), alg=ctx.field("alg", str, required=False))
    return {"active": new, "retired": old}


@R.add("POST", OP + "/keys/{kid}/revoke", auth="operator")
def op_key_revoke(ctx: Ctx) -> Any:
    return {"replacement": ctx.core.keyring.revoke(ctx.params["kid"])}


@R.add("POST", OP + "/housekeeping/prune", auth="operator")
def op_prune(ctx: Ctx) -> Any:
    return {"sessions_expired": ctx.core.sessions.prune()}

"""SCIM 2.0 endpoints under /scim/v2, authenticated by a per-organization provisioning credential."""

from __future__ import annotations

from typing import Any

from ..admin.provisioning import ScimError
from .framework import Ctx, Response
from .routes import REGISTRY as R

S = "/scim/v2"


def _base(ctx: Ctx) -> str:
    return ctx.core.settings.issuer.rstrip("/") + S


def _actor(ctx: Ctx) -> str:
    if ctx.scim is None:
        raise AssertionError("internal invariant violated")
    return f"scim:{ctx.scim['token_id']}"


def _doc(ctx: Ctx, status: int, doc: dict) -> Response:
    headers = {"ETag": doc["meta"]["version"]} if "meta" in doc and "version" in doc["meta"] else {}
    if status == 201:
        headers["Location"] = doc["meta"]["location"]
    return Response.json(status, doc, headers, "application/scim+json")


def _if_match(ctx: Ctx) -> str | None:
    return ctx.req.header("if-match")


@R.add("GET", S + "/ServiceProviderConfig", auth="scim", limit="scim", scim=True)
def spc(ctx: Ctx) -> Any:
    return ctx.core.scim.service_provider_config()


@R.add("GET", S + "/ResourceTypes", auth="scim", limit="scim", scim=True)
def resource_types(ctx: Ctx) -> Any:
    return ctx.core.scim.resource_types()


@R.add("GET", S + "/Schemas", auth="scim", limit="scim", scim=True)
def schemas(ctx: Ctx) -> Any:
    return ctx.core.scim.schemas()


def _unsupported_projection(ctx: Ctx) -> None:
    for p in ("attributes", "excludedAttributes", "sortBy", "sortOrder"):
        if p in ctx.req.query:
            raise ScimError(400, "invalidValue", f"{p} is not supported")


@R.add("GET", S + "/Users", auth="scim", limit="scim", scim=True)
def users_list(ctx: Ctx) -> Any:
    _unsupported_projection(ctx)
    q = ctx.req
    return ctx.core.scim.users_list(ctx.org_id, filter=q.q1("filter"), start_index=q.q1("startIndex"), count=q.q1("count"), base=_base(ctx))  # type: ignore[arg-type]


@R.add("POST", S + "/Users", auth="scim", limit="scim", body="json", scim=True)
def users_create(ctx: Ctx) -> Any:
    if ctx.scim is None:
        raise AssertionError("internal invariant violated")
    return _doc(ctx, 201, ctx.core.scim.user_create(ctx.org_id, ctx.body, provider=ctx.scim["provider"], actor=_actor(ctx), base=_base(ctx)))  # type: ignore[arg-type]


@R.add("GET", S + "/Users/{id}", auth="scim", limit="scim", scim=True)
def users_get(ctx: Ctx) -> Any:
    _unsupported_projection(ctx)
    return _doc(ctx, 200, ctx.core.scim.user_get(ctx.org_id, ctx.params["id"], base=_base(ctx)))  # type: ignore[arg-type]


@R.add("PUT", S + "/Users/{id}", auth="scim", limit="scim", body="json", scim=True)
def users_put(ctx: Ctx) -> Any:
    return _doc(ctx, 200, ctx.core.scim.user_replace(ctx.org_id, ctx.params["id"], ctx.body, actor=_actor(ctx), if_match=_if_match(ctx), base=_base(ctx)))  # type: ignore[arg-type]


@R.add("PATCH", S + "/Users/{id}", auth="scim", limit="scim", body="json", scim=True)
def users_patch(ctx: Ctx) -> Any:
    return _doc(ctx, 200, ctx.core.scim.user_patch(ctx.org_id, ctx.params["id"], ctx.body, actor=_actor(ctx), if_match=_if_match(ctx), base=_base(ctx)))  # type: ignore[arg-type]


@R.add("DELETE", S + "/Users/{id}", auth="scim", limit="scim", scim=True)
def users_delete(ctx: Ctx) -> Any:
    ctx.core.scim.user_delete(ctx.org_id, ctx.params["id"], actor=_actor(ctx), if_match=_if_match(ctx))  # type: ignore[arg-type]
    return 204, None


@R.add("GET", S + "/Groups", auth="scim", limit="scim", scim=True)
def groups_list(ctx: Ctx) -> Any:
    _unsupported_projection(ctx)
    q = ctx.req
    return ctx.core.scim.groups_list(ctx.org_id, filter=q.q1("filter"), start_index=q.q1("startIndex"), count=q.q1("count"), base=_base(ctx))  # type: ignore[arg-type]


@R.add("POST", S + "/Groups", auth="scim", limit="scim", body="json", scim=True)
def groups_create(ctx: Ctx) -> Any:
    return _doc(ctx, 201, ctx.core.scim.group_create(ctx.org_id, ctx.body, actor=_actor(ctx), base=_base(ctx)))  # type: ignore[arg-type]


@R.add("GET", S + "/Groups/{id}", auth="scim", limit="scim", scim=True)
def groups_get(ctx: Ctx) -> Any:
    return _doc(ctx, 200, ctx.core.scim.group_get(ctx.org_id, ctx.params["id"], base=_base(ctx)))  # type: ignore[arg-type]


@R.add("PUT", S + "/Groups/{id}", auth="scim", limit="scim", body="json", scim=True)
def groups_put(ctx: Ctx) -> Any:
    return _doc(ctx, 200, ctx.core.scim.group_replace(ctx.org_id, ctx.params["id"], ctx.body, actor=_actor(ctx), if_match=_if_match(ctx), base=_base(ctx)))  # type: ignore[arg-type]


@R.add("PATCH", S + "/Groups/{id}", auth="scim", limit="scim", body="json", scim=True)
def groups_patch(ctx: Ctx) -> Any:
    return _doc(ctx, 200, ctx.core.scim.group_patch(ctx.org_id, ctx.params["id"], ctx.body, actor=_actor(ctx), if_match=_if_match(ctx), base=_base(ctx)))  # type: ignore[arg-type]


@R.add("DELETE", S + "/Groups/{id}", auth="scim", limit="scim", scim=True)
def groups_delete(ctx: Ctx) -> Any:
    ctx.core.scim.group_delete(ctx.org_id, ctx.params["id"], actor=_actor(ctx), if_match=_if_match(ctx))  # type: ignore[arg-type]
    return 204, None

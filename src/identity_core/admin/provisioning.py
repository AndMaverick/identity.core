"""SCIM 2.0 (RFC 7643, RFC 7644) provisioning subset for users and groups.

Implemented: bearer-token authentication with per-organization, revocable provisioning credentials;
Users and Groups with create, read, list (filter, pagination), replace, patch and delete; ServiceProviderConfig,
ResourceTypes and Schemas discovery; weak ETags with If-Match; SCIM error documents.
Not implemented (and advertised as unsupported in ServiceProviderConfig): bulk, sort, changePassword,
`attributes` / `excludedAttributes` projection, filter operators other than eq, ne, co, sw, pr joined by `and`.

Semantics worth knowing:
  * `active` is true for accounts in state active or pending (provisioned, awaiting a credential) and false for
    disabled, suspended and locked ones. SCIM can toggle active <-> disabled only: an administrative suspension or
    lock is never lifted by an IdP sync.
  * `userName` and `externalId` are immutable after creation (mutability error); omitted attributes on PUT are unchanged.
  * DELETE tombstones the account (irreversible) after revoking every session and token.
  * A credential bound to a federation provider links each created user's `externalId` to that provider, so the user
    can sign in through it at once; an unbound credential creates pending users that need an invitation.
  * Everything a credential does is confined to its organization and audited as `scim:<credential id>`.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from ..errors import AuthenticationError, Conflict, IdentityError, NotFound, StateError, ValidationError
from ..util import canonical_json, check_str, consteq, new_id, norm_name, random_secret, split_token

if TYPE_CHECKING:
    from ..core import Core

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
MAX_PAGE = 200
MAX_PATCH_OPS = 100
MAX_GROUP_MEMBERS = 5000
MAX_TOKENS_PER_ORG = 10
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,253}$")


class ScimError(IdentityError):
    def __init__(self, status: int, scim_type: str | None, detail: str):
        super().__init__(detail, code=scim_type or "scim_error")
        self.status, self.scim_type, self.detail = status, scim_type, detail

    def to_dict(self) -> dict:
        out: dict[str, Any] = {"schemas": [ERROR_SCHEMA], "status": str(self.status), "detail": self.detail}
        if self.scim_type:
            out["scimType"] = self.scim_type
        return out


def _iso(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _etag(doc: dict) -> str:
    body = {k: v for k, v in doc.items() if k != "meta"}
    return 'W/"' + hashlib.sha256(canonical_json(body)).hexdigest()[:24] + '"'


def _like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# --------------------------------------------------------------------------- filters
_CLAUSE = re.compile(r'^\s*([A-Za-z][\w.]*)\s+(eq|ne|co|sw|pr)(?:\s+("(?:[^"\\]|\\.)*"|true|false))?\s*$', re.I)


def parse_filter(text: Any, fields: dict[str, Callable[[str, str | None], tuple[str, list]]]) -> tuple[str, list]:
    """Translate a small SCIM filter to a parameterised SQL fragment. Only whitelisted attributes reach SQL."""
    if text is None or text == "":
        return "1=1", []
    if not isinstance(text, str) or len(text) > 512:
        raise ScimError(400, "invalidFilter", "filter is too long or malformed")
    parts = re.split(r"\s+and\s+", text, flags=re.I)
    if len(parts) > 5:
        raise ScimError(400, "tooMany", "at most 5 filter clauses are supported")
    sql, params = [], []
    for part in parts:
        m = _CLAUSE.match(part)
        if not m:
            raise ScimError(400, "invalidFilter", "unsupported filter syntax; use `attr op value` clauses joined by `and`")
        attr, op, raw = m.group(1).lower(), m.group(2).lower(), m.group(3)
        if attr not in fields:
            raise ScimError(400, "invalidFilter", f"filtering on {attr!r} is not supported")
        if op == "pr":
            if raw is not None:
                raise ScimError(400, "invalidFilter", "pr takes no value")
            value: str | None = None
        else:
            if raw is None:
                raise ScimError(400, "invalidFilter", f"{op} needs a value")
            value = json.loads(raw) if raw.startswith('"') else raw
            if not isinstance(value, str) and raw not in ("true", "false"):
                raise ScimError(400, "invalidFilter", "bad value")
        frag, ps = fields[attr](op, value)
        sql.append(frag)
        params.extend(ps)
    return " AND ".join(f"({s})" for s in sql), params


def _text_field(column: str, *, norm: bool) -> Callable[[str, str | None], tuple[str, list]]:
    def build(op: str, value: str | None) -> tuple[str, list]:
        if op == "pr":
            return f"{column} IS NOT NULL AND {column}<>''", []
        v = norm_name(value or "") if norm else (value or "")
        col = column if norm else f"lower({column})"
        v = v if norm else v.casefold()
        return {
            "eq": (f"{col}=?", [v]), "ne": (f"({col}<>? OR {col} IS NULL)", [v]),
            "co": (f"{col} LIKE ? ESCAPE '\\'", [f"%{_like(v)}%"]), "sw": (f"{col} LIKE ? ESCAPE '\\'", [f"{_like(v)}%"]),
        }[op]
    return build


def _active_field(op: str, value: str | None) -> tuple[str, list]:
    if op not in ("eq", "ne") or value not in ("true", "false"):
        raise ScimError(400, "invalidFilter", "active supports eq true or eq false")
    want = (value == "true") == (op == "eq")
    return ("state IN ('active','pending')" if want else "state NOT IN ('active','pending')"), []


USER_FILTERS = {
    "id": _text_field("id", norm=True), "username": _text_field("username_norm", norm=True), "externalid": _text_field("external_id", norm=False),
    "emails.value": _text_field("email", norm=False), "emails": _text_field("email", norm=False), "displayname": _text_field("display_name", norm=False),
    "active": _active_field,
}
GROUP_FILTERS = {"id": _text_field("id", norm=True), "displayname": _text_field("name_norm", norm=True)}


class ScimService:
    def __init__(self, core: Core):
        self.core = core

    # ------------------------------------------------------------------ credentials
    def create_token(self, org_id: str, name: str, *, provider: str | None = None, actor: str) -> dict:
        check_str(name, "name", max_len=100)
        core = self.core
        with core.db.tx() as tx:
            org = tx.one("SELECT state FROM orgs WHERE id=?", (org_id,))
            if org is None or org["state"] != "active":
                raise NotFound("organization not found")
            if provider is not None and not tx.one("SELECT 1 FROM federation_providers WHERE org_id=? AND name=?", (org_id, provider)):
                raise NotFound("provider not found")
            n = tx.agg("SELECT COUNT(*) AS n FROM provisioning_tokens WHERE org_id=? AND revoked_at IS NULL", (org_id,))["n"]
            if n >= MAX_TOKENS_PER_ORG:
                raise StateError(f"at most {MAX_TOKENS_PER_ORG} active provisioning credentials per organization")
            tid, raw = new_id("prv_"), random_secret(32)
            tx.execute("INSERT INTO provisioning_tokens(id,org_id,name,secret_mac,created_at,provider) VALUES(?,?,?,?,?,?)",
                       (tid, org_id, name, core.vault.mac("provisioning", raw), core.clock.now(), provider))
            core.audit.record(tx, org_id, actor, "provisioning.token.create", tid, {"name": name, "provider": provider})
        return {"id": tid, "name": name, "provider": provider, "token": f"{tid}.{raw}"}

    def revoke_token(self, org_id: str, token_id: str, *, actor: str) -> None:
        with self.core.db.tx() as tx:
            cur = tx.execute("UPDATE provisioning_tokens SET revoked_at=? WHERE id=? AND org_id=? AND revoked_at IS NULL",
                             (self.core.clock.now(), token_id, org_id))
            if cur.rowcount == 0:
                raise NotFound("credential not found")
            self.core.audit.record(tx, org_id, actor, "provisioning.token.revoke", token_id, {})

    def list_tokens(self, org_id: str) -> list[dict]:
        return [{"id": r["id"], "name": r["name"], "provider": r["provider"], "created_at": r["created_at"], "revoked_at": r["revoked_at"],
                 "last_used_at": r["last_used_at"]}
                for r in self.core.db.all("SELECT * FROM provisioning_tokens WHERE org_id=? ORDER BY created_at, id", (org_id,))]

    def authenticate(self, token: Any, *, ip: str | None = None) -> dict:
        """Returns {org_id, token_id, provider}. Failures are uniform and a bad secret for a real id is a security event."""
        core = self.core
        tid, raw = split_token(token)
        mac = core.vault.mac("provisioning", raw)
        denied_org: str | None = None
        out: dict | None = None
        with core.db.tx() as tx:
            row = tx.one("SELECT * FROM provisioning_tokens WHERE id=?", (tid,)) if tid.startswith("prv_") else None
            stored = row["secret_mac"] if row else core.vault.mac("provisioning", "none")
            good = consteq(stored, mac) and row is not None and row["revoked_at"] is None and core.orgs.is_operational(row["org_id"], tx)
            if good and row is not None:
                tx.execute("UPDATE provisioning_tokens SET last_used_at=? WHERE id=?", (core.clock.now(), tid))
                out = {"org_id": row["org_id"], "token_id": tid, "provider": row["provider"]}
            elif row is not None:
                denied_org = row["org_id"]
                core.events.emit(tx, denied_org, "provisioning_denied", ip=ip, detail={"prv": tid, "revoked": row["revoked_at"] is not None})
        if out is None:
            raise AuthenticationError("invalid provisioning credential")
        return out

    # ------------------------------------------------------------------ discovery
    def service_provider_config(self) -> dict:
        return {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"], "patch": {"supported": True},
            "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0}, "filter": {"supported": True, "maxResults": MAX_PAGE},
            "changePassword": {"supported": False}, "sort": {"supported": False}, "etag": {"supported": True},
            "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Provisioning credential", "description": "Per-organization bearer credential",
                                       "primary": True}],
        }

    def resource_types(self) -> dict:
        res = [{"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": n, "name": n, "endpoint": f"/{n}s", "schema": s}
               for n, s in (("User", USER_SCHEMA), ("Group", GROUP_SCHEMA))]
        return {"schemas": [LIST_SCHEMA], "totalResults": 2, "itemsPerPage": 2, "startIndex": 1, "Resources": res}

    def schemas(self) -> dict:
        def attr(name: str, typ: str = "string", **kw: Any) -> dict:
            return {"name": name, "type": typ, "multiValued": False, "required": False, "mutability": "readWrite", "returned": "default", **kw}

        user = {"id": USER_SCHEMA, "name": "User", "description": "User account", "attributes": [
            attr("userName", required=True, mutability="immutable", uniqueness="server"), attr("externalId", mutability="immutable"),
            attr("displayName"), attr("name", "complex"), attr("emails", "complex", multiValued=True), attr("active", "boolean")]}
        group = {"id": GROUP_SCHEMA, "name": "Group", "description": "Group", "attributes": [
            attr("displayName", required=True, uniqueness="server"), attr("members", "complex", multiValued=True)]}
        return {"schemas": [LIST_SCHEMA], "totalResults": 2, "itemsPerPage": 2, "startIndex": 1, "Resources": [user, group]}

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _schemas(body: Any, expected: str) -> dict:
        if not isinstance(body, dict):
            raise ScimError(400, "invalidSyntax", "request body must be a JSON object")
        schemas = body.get("schemas")
        if not isinstance(schemas, list) or expected not in schemas:
            raise ScimError(400, "invalidSyntax", f"schemas must include {expected}")
        return body

    def _guard(self, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except ScimError:
            raise
        except NotFound as exc:
            raise ScimError(404, None, str(exc)) from exc
        except Conflict as exc:
            if exc.code == "invalid_state":
                raise ScimError(409, "mutability", str(exc)) from exc
            raise ScimError(409, "uniqueness", str(exc)) from exc
        except ValidationError as exc:
            raise ScimError(400, "invalidValue", str(exc)) from exc

    def _user_doc(self, row: Any, base: str) -> dict:
        doc: dict[str, Any] = {"schemas": [USER_SCHEMA], "id": row["id"], "userName": row["username"], "displayName": row["display_name"] or row["username"],
                               "name": {"formatted": row["display_name"] or row["username"]}, "active": row["state"] in ("active", "pending")}
        if row["external_id"]:
            doc["externalId"] = row["external_id"]
        if row["email"]:
            doc["emails"] = [{"value": row["email"], "type": "work", "primary": True}]
        doc["meta"] = {"resourceType": "User", "created": _iso(row["created_at"]), "lastModified": _iso(row["updated_at"]),
                       "location": f"{base}/Users/{row['id']}"}
        doc["meta"]["version"] = _etag(doc)
        return doc

    def _group_doc(self, tx, row: Any, base: str) -> dict:
        members = []
        for m in tx.all("SELECT * FROM group_members WHERE group_id=? AND state<>'removed' ORDER BY member_id", (row["id"],)):
            kind = "Group" if m["member_kind"] == "group" else "User"
            members.append({"value": m["member_id"], "type": kind, "$ref": f"{base}/{kind}s/{m['member_id']}"})
        attrs = json.loads(row["attrs"])
        doc: dict[str, Any] = {"schemas": [GROUP_SCHEMA], "id": row["id"], "displayName": row["name"], "members": members}
        if attrs.get("externalId"):
            doc["externalId"] = attrs["externalId"]
        doc["meta"] = {"resourceType": "Group", "created": _iso(row["created_at"]), "location": f"{base}/Groups/{row['id']}"}
        doc["meta"]["version"] = _etag(doc)
        return doc

    @staticmethod
    def _page(startindex: Any, count: Any) -> tuple[int, int]:
        try:
            start = 1 if startindex is None else int(startindex)
            cnt = 100 if count is None else int(count)
        except (TypeError, ValueError) as exc:
            raise ScimError(400, "invalidValue", "startIndex and count must be integers") from exc
        return max(1, start), max(0, min(cnt, MAX_PAGE))

    @staticmethod
    def _check_version(doc: dict, if_match: str | None) -> None:
        if if_match is not None and if_match != "*" and if_match != doc["meta"]["version"]:
            raise ScimError(412, "invalidVers", "the resource changed since it was read")

    # ------------------------------------------------------------------ users
    def user_row(self, org_id: str, uid: Any):
        row = self.core.db.one("SELECT * FROM principals WHERE id=? AND org_id=? AND kind='user' AND state<>'deleted'", (uid, org_id)) if isinstance(uid, str) else None
        if row is None:
            raise ScimError(404, None, "user not found")
        return row

    def users_list(self, org_id: str, *, filter: str | None = None, start_index: Any = None, count: Any = None, base: str = "") -> dict:
        where, params = parse_filter(filter, USER_FILTERS)
        start, cnt = self._page(start_index, count)
        base_sql = f"FROM principals WHERE org_id=? AND kind='user' AND state<>'deleted' AND {where}"
        total = self.core.db.agg(f"SELECT COUNT(*) AS n {base_sql}", [org_id, *params])["n"]
        rows = self.core.db.all(f"SELECT * {base_sql} ORDER BY created_at, rowid LIMIT ? OFFSET ?", [org_id, *params, cnt, start - 1])
        return {"schemas": [LIST_SCHEMA], "totalResults": total, "startIndex": start, "itemsPerPage": len(rows),
                "Resources": [self._user_doc(r, base) for r in rows]}

    def user_get(self, org_id: str, uid: str, *, base: str = "") -> dict:
        return self._user_doc(self.user_row(org_id, uid), base)

    @staticmethod
    def _primary_email(body: dict) -> str | None:
        emails = body.get("emails")
        if emails is None:
            return None
        if not isinstance(emails, list) or len(emails) > 20 or not all(isinstance(e, dict) for e in emails):
            raise ScimError(400, "invalidValue", "emails must be a list of objects")
        chosen = next((e for e in emails if e.get("primary") is True), emails[0] if emails else None)
        if chosen is None:
            return None
        value = chosen.get("value")
        if not isinstance(value, str) or not _EMAIL_RE.match(value) or len(value) > 254:
            raise ScimError(400, "invalidValue", "email address is malformed")
        return value

    @staticmethod
    def _display(body: dict, fallback: str | None) -> str | None:
        if isinstance(body.get("displayName"), str):
            return body["displayName"]
        name = body.get("name")
        if isinstance(name, dict):
            if isinstance(name.get("formatted"), str) and name["formatted"]:
                return name["formatted"]
            full = " ".join(p for p in (name.get("givenName"), name.get("familyName")) if isinstance(p, str) and p)
            if full:
                return full
        return fallback

    def user_create(self, org_id: str, body: Any, *, provider: str | None, actor: str, base: str = "") -> dict:
        body = self._schemas(body, USER_SCHEMA)
        username = body.get("userName")
        if not isinstance(username, str):
            raise ScimError(400, "invalidValue", "userName is required")
        ext = body.get("externalId")
        if ext is not None and (not isinstance(ext, str) or not 0 < len(ext) <= 255):
            raise ScimError(400, "invalidValue", "externalId must be a string of 1 to 255 characters")
        active = body.get("active", True)
        if not isinstance(active, bool):
            raise ScimError(400, "invalidValue", "active must be a boolean")
        email = self._primary_email(body)
        display = self._display(body, username) or username

        def run() -> dict:
            core = self.core
            with core.db.tx() as tx:
                if provider and ext:
                    user = core.principals.create_federated_user(org_id, username, email=email, display_name=display, actor=actor, external_id=ext)
                    core.federation._link(tx, org_id, provider, ext, user["id"], actor=actor)
                else:
                    user = core.principals.create_user(org_id, username, password=None, email=email, display_name=display, external_id=ext, actor=actor)
                    if active:
                        core.recovery.invite(org_id, user["id"], actor=actor)
                if not active:
                    core.principals.transition(org_id, user["id"], "disabled", actor=actor, reason="provisioned inactive", tx=tx)
                return self._user_doc(self.user_row(org_id, user["id"]), base)

        return self._guard(run)

    def user_replace(self, org_id: str, uid: str, body: Any, *, actor: str, if_match: str | None = None, base: str = "") -> dict:
        body = self._schemas(body, USER_SCHEMA)
        row = self.user_row(org_id, uid)
        self._check_version(self._user_doc(row, base), if_match)
        changes: dict[str, Any] = {}
        if "userName" in body:
            changes["username"] = body["userName"]
        if "externalId" in body:
            changes["externalid"] = body["externalId"]
        if "active" in body:
            changes["active"] = body["active"]
        disp = self._display(body, None)
        if disp is not None:
            changes["displayname"] = disp
        email = self._primary_email(body)
        if email is not None:
            changes["email"] = email
        return self._apply_user(org_id, row, changes, actor=actor, base=base)

    def _apply_user(self, org_id: str, row: Any, changes: dict[str, Any], *, actor: str, base: str) -> dict:
        def run() -> dict:
            core = self.core
            with core.db.tx() as tx:
                cur = self.user_row(org_id, row["id"])
                if "username" in changes and (not isinstance(changes["username"], str) or norm_name(changes["username"]) != cur["username_norm"]):
                    raise ScimError(400, "mutability", "userName is immutable")
                if "externalid" in changes and changes["externalid"] != cur["external_id"]:
                    raise ScimError(400, "mutability", "externalId is immutable")
                kw: dict[str, Any] = {}
                if "displayname" in changes:
                    if not isinstance(changes["displayname"], str):
                        raise ScimError(400, "invalidValue", "displayName must be a string")
                    kw["display_name"] = changes["displayname"]
                if "email" in changes:
                    if not isinstance(changes["email"], str) or not _EMAIL_RE.match(changes["email"]):
                        raise ScimError(400, "invalidValue", "email address is malformed")
                    kw["email"] = changes["email"]
                if kw:
                    core.principals.update(org_id, cur["id"], actor=actor, **kw)
                if "active" in changes:
                    want = changes["active"]
                    if not isinstance(want, bool):
                        raise ScimError(400, "invalidValue", "active must be a boolean")
                    state = cur["state"]
                    if want and state == "disabled":
                        core.principals.transition(org_id, cur["id"], "active", actor=actor, reason="scim reactivation", tx=tx)
                    elif want and state in ("suspended", "locked"):
                        raise ScimError(409, "mutability", f"account is administratively {state}; provisioning cannot lift that")
                    elif not want and state != "disabled":
                        core.principals.transition(org_id, cur["id"], "disabled", actor=actor, reason="scim deactivation", tx=tx)
                return self._user_doc(self.user_row(org_id, cur["id"]), base)

        return self._guard(run)

    _USER_PATHS = {"username", "externalid", "active", "displayname", "name.formatted", "name.givenname", "name.familyname", "name",
                   "emails", "emails.value"}

    def user_patch(self, org_id: str, uid: str, body: Any, *, actor: str, if_match: str | None = None, base: str = "") -> dict:
        body = self._schemas(body, PATCH_SCHEMA)
        row = self.user_row(org_id, uid)
        self._check_version(self._user_doc(row, base), if_match)
        ops = self._ops(body)
        changes: dict[str, Any] = {}
        name_parts: dict[str, str] = {}
        for op, path, value in ops:
            paths = [(path, value)] if path else [(k, v) for k, v in self._obj(value).items()]
            for p, v in paths:
                key = self._user_path(p)
                if op == "remove":
                    if key in ("displayname", "name", "name.formatted"):
                        changes["displayname"] = row["username"]
                    elif key in ("name.givenname", "name.familyname"):
                        continue
                    else:
                        raise ScimError(400, "mutability", f"attribute {p!r} cannot be removed")
                elif key == "name" and isinstance(v, dict):
                    if isinstance(v.get("formatted"), str):
                        changes["displayname"] = v["formatted"]
                    for part in ("givenName", "familyName"):
                        if isinstance(v.get(part), str):
                            name_parts[part] = v[part]
                elif key in ("name.givenname", "name.familyname"):
                    name_parts["givenName" if key.endswith("givenname") else "familyName"] = v
                elif key == "name.formatted":
                    changes["displayname"] = v
                elif key in ("emails", "emails.value"):
                    changes["email"] = v if key == "emails.value" else self._primary_email({"emails": v if isinstance(v, list) else [v]})
                else:
                    changes[key] = v
        if name_parts and "displayname" not in changes:
            full = " ".join(name_parts.get(k, "") for k in ("givenName", "familyName")).strip()
            if full:
                changes["displayname"] = full
        return self._apply_user(org_id, row, changes, actor=actor, base=base)

    def user_delete(self, org_id: str, uid: str, *, actor: str, if_match: str | None = None) -> None:
        row = self.user_row(org_id, uid)
        self._check_version(self._user_doc(row, ""), if_match)
        self._guard(lambda: self.core.principals.transition(org_id, row["id"], "deleted", actor=actor, reason="scim delete"))

    # ------------------------------------------------------------------ patch plumbing
    @staticmethod
    def _ops(body: dict) -> list[tuple[str, str | None, Any]]:
        ops = body.get("Operations")
        if not isinstance(ops, list) or not 0 < len(ops) <= MAX_PATCH_OPS:
            raise ScimError(400, "invalidSyntax", f"Operations must be a list of 1 to {MAX_PATCH_OPS} items")
        out = []
        for o in ops:
            if not isinstance(o, dict) or not isinstance(o.get("op"), str) or o["op"].lower() not in ("add", "replace", "remove"):
                raise ScimError(400, "invalidSyntax", "each operation needs op of add, replace or remove")
            path = o.get("path")
            if path is not None and (not isinstance(path, str) or len(path) > 256):
                raise ScimError(400, "invalidPath", "path must be a string")
            if path is None and o["op"].lower() == "remove":
                raise ScimError(400, "noTarget", "remove requires a path")
            out.append((o["op"].lower(), path, o.get("value")))
        return out

    @staticmethod
    def _obj(value: Any) -> dict:
        if not isinstance(value, dict):
            raise ScimError(400, "invalidValue", "a pathless operation needs an object value")
        return value

    def _user_path(self, path: str) -> str:
        p = path.strip()
        for prefix in (USER_SCHEMA + ":",):
            if p.lower().startswith(prefix.lower()):
                p = p[len(prefix):]
        p = re.sub(r"\[[^\]]*\]", "", p).lower()  # emails[type eq "work"].value -> emails.value
        if p not in self._USER_PATHS:
            raise ScimError(400, "invalidPath", f"unsupported path {path!r}")
        return p

    # ------------------------------------------------------------------ groups
    def group_row(self, tx, org_id: str, gid: Any):
        row = tx.one("SELECT * FROM groups WHERE id=? AND org_id=?", (gid, org_id)) if isinstance(gid, str) else None
        if row is None:
            raise ScimError(404, None, "group not found")
        return row

    def groups_list(self, org_id: str, *, filter: str | None = None, start_index: Any = None, count: Any = None, base: str = "") -> dict:
        where, params = parse_filter(filter, GROUP_FILTERS)
        start, cnt = self._page(start_index, count)
        with self.core.db.snapshot() as tx:
            total = tx.agg(f"SELECT COUNT(*) AS n FROM groups WHERE org_id=? AND {where}", [org_id, *params])["n"]  # noqa: S608 (static fragments only: columns come from an allowlist, values are bound parameters)  # nosec B608
            rows = tx.all(f"SELECT * FROM groups WHERE org_id=? AND {where} ORDER BY created_at, rowid LIMIT ? OFFSET ?", [org_id, *params, cnt, start - 1])  # noqa: S608 (static fragments only: columns come from an allowlist, values are bound parameters)  # nosec B608
            return {"schemas": [LIST_SCHEMA], "totalResults": total, "startIndex": start, "itemsPerPage": len(rows),
                    "Resources": [self._group_doc(tx, r, base) for r in rows]}

    def group_get(self, org_id: str, gid: str, *, base: str = "") -> dict:
        with self.core.db.snapshot() as tx:
            return self._group_doc(tx, self.group_row(tx, org_id, gid), base)

    @staticmethod
    def _member_ids(value: Any) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list) or len(value) > MAX_GROUP_MEMBERS:
            raise ScimError(400, "invalidValue", "members must be a list")
        ids = []
        for m in value:
            if not isinstance(m, dict) or not isinstance(m.get("value"), str):
                raise ScimError(400, "invalidValue", "each member needs a string value")
            ids.append(m["value"])
        return ids

    def _set_members(self, tx, org_id: str, gid: str, *, add: list[str], remove: list[str], actor: str) -> None:
        core = self.core
        for mid in remove:
            cur = tx.one("SELECT state FROM group_members WHERE group_id=? AND member_id=?", (gid, mid))
            if cur is not None and cur["state"] != "removed":
                core.groups.remove_member(org_id, gid, mid, actor=actor)
        for mid in add:
            try:
                core.groups.add_member(org_id, gid, mid, actor=actor)
            except StateError as exc:
                if "already" not in str(exc):  # re-adding an existing active member is a no-op
                    raise

    def group_create(self, org_id: str, body: Any, *, actor: str, base: str = "") -> dict:
        body = self._schemas(body, GROUP_SCHEMA)
        name = body.get("displayName")
        if not isinstance(name, str):
            raise ScimError(400, "invalidValue", "displayName is required")
        ext = body.get("externalId")
        if ext is not None and (not isinstance(ext, str) or not 0 < len(ext) <= 255):
            raise ScimError(400, "invalidValue", "externalId must be a string of 1 to 255 characters")
        members = self._member_ids(body.get("members"))

        def run() -> dict:
            with self.core.db.tx() as tx:
                g = self.core.groups.create(org_id, name, attrs={"externalId": ext} if ext else None, actor=actor)
                self._set_members(tx, org_id, g["id"], add=members, remove=[], actor=actor)
                return self._group_doc(tx, self.group_row(tx, org_id, g["id"]), base)

        return self._guard(run)

    def group_replace(self, org_id: str, gid: str, body: Any, *, actor: str, if_match: str | None = None, base: str = "") -> dict:
        body = self._schemas(body, GROUP_SCHEMA)
        name = body.get("displayName")
        if not isinstance(name, str):
            raise ScimError(400, "invalidValue", "displayName is required")
        members = self._member_ids(body.get("members"))

        def run() -> dict:
            with self.core.db.tx() as tx:
                row = self.group_row(tx, org_id, gid)
                self._check_version(self._group_doc(tx, row, base), if_match)
                self._rename(org_id, row, name, actor)
                current = {r["member_id"] for r in tx.all("SELECT member_id FROM group_members WHERE group_id=? AND state<>'removed'", (gid,))}
                self._set_members(tx, org_id, gid, add=[m for m in members if m not in current], remove=sorted(current - set(members)), actor=actor)
                return self._group_doc(tx, self.group_row(tx, org_id, gid), base)

        return self._guard(run)

    def _rename(self, org_id: str, row: Any, name: str, actor: str) -> None:
        if name != row["name"]:
            self.core.groups.rename(org_id, row["id"], name, actor=actor)

    _MEMBER_PATH = re.compile(r'^members\[\s*value\s+eq\s+"([^"]{1,200})"\s*\]$', re.I)

    def group_patch(self, org_id: str, gid: str, body: Any, *, actor: str, if_match: str | None = None, base: str = "") -> dict:
        body = self._schemas(body, PATCH_SCHEMA)
        ops = self._ops(body)

        def run() -> dict:
            with self.core.db.tx() as tx:
                row = self.group_row(tx, org_id, gid)
                self._check_version(self._group_doc(tx, row, base), if_match)
                for op, path, value in ops:
                    items = [(path, value)] if path else list(self._obj(value).items())
                    for p, v in items:
                        key = p.strip().lower()
                        if key.startswith(GROUP_SCHEMA.lower() + ":"):
                            key = key[len(GROUP_SCHEMA) + 1:]
                        m = self._MEMBER_PATH.match(p.strip())
                        if key == "displayname":
                            if op == "remove" or not isinstance(v, str):
                                raise ScimError(400, "invalidValue", "displayName must be replaced with a string")
                            self._rename(org_id, self.group_row(tx, org_id, gid), v, actor)
                        elif m and op == "remove":
                            self._set_members(tx, org_id, gid, add=[], remove=[m.group(1)], actor=actor)
                        elif key == "members":
                            ids = self._member_ids(v)
                            current = {r["member_id"] for r in tx.all("SELECT member_id FROM group_members WHERE group_id=? AND state<>'removed'", (gid,))}
                            if op == "add":
                                self._set_members(tx, org_id, gid, add=ids, remove=[], actor=actor)
                            elif op == "remove":
                                self._set_members(tx, org_id, gid, add=[], remove=ids or sorted(current), actor=actor)
                            else:
                                self._set_members(tx, org_id, gid, add=[i for i in ids if i not in current], remove=sorted(current - set(ids)), actor=actor)
                        elif key == "externalid":
                            raise ScimError(400, "mutability", "externalId is immutable")
                        else:
                            raise ScimError(400, "invalidPath", f"unsupported path {p!r}")
                return self._group_doc(tx, self.group_row(tx, org_id, gid), base)

        return self._guard(run)

    def group_delete(self, org_id: str, gid: str, *, actor: str, if_match: str | None = None) -> None:
        with self.core.db.snapshot() as tx:
            row = self.group_row(tx, org_id, gid)
            self._check_version(self._group_doc(tx, row, ""), if_match)
        self._guard(lambda: self.core.groups.delete(org_id, gid, actor=actor))


__all__ = ["ScimService", "ScimError", "parse_filter"]

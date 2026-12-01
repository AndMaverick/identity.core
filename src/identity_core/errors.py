"""Exception hierarchy. Every error carries a stable machine code and an HTTP status."""

from __future__ import annotations

from typing import Any


class IdentityError(Exception):
    code = "error"
    status = 400

    def __init__(self, message: str = "", *, code: str | None = None, details: dict | None = None):
        super().__init__(message or self.code)
        if code:
            self.code = code
        self.details = details or {}

    def to_dict(self) -> dict:
        out: dict[str, Any] = {"error": self.code, "message": str(self)}
        if self.details:
            out["details"] = self.details
        return out


class ValidationError(IdentityError):
    code = "invalid_request"
    status = 400


class AuthenticationError(IdentityError):
    code = "unauthenticated"
    status = 401


class InvalidCredentials(AuthenticationError):
    code = "invalid_credentials"


class TokenError(AuthenticationError):
    """Token rejected. `reason` is a stable internal reason, not exposed in detail to clients."""

    code = "invalid_token"

    def __init__(self, reason: str):
        super().__init__("token rejected", details={})
        self.reason = reason


class PermissionDenied(IdentityError):
    code = "forbidden"
    status = 403


class NotFound(IdentityError):
    code = "not_found"
    status = 404


class Conflict(IdentityError):
    code = "conflict"
    status = 409


class StateError(Conflict):
    code = "invalid_state"


class ApprovalRequired(Conflict):
    code = "approval_required"


class RateLimited(IdentityError):
    code = "rate_limited"
    status = 429

    def __init__(self, message: str = "", *, retry_after: float = 1.0):
        super().__init__(message or "too many requests")
        self.retry_after = retry_after


class AccountLocked(RateLimited):
    code = "account_locked"


class MigrationError(IdentityError):
    code = "migration_error"
    status = 500


class DatabaseLockedError(IdentityError):
    code = "database_locked"
    status = 500


class PolicyError(ValidationError):
    code = "invalid_policy"


class ExpressionError(PolicyError):
    code = "invalid_expression"


class StaleReadError(Conflict):
    code = "stale_read"

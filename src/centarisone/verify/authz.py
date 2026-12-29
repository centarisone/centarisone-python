"""A thin client for `POST /api/v1/authz/check`. Contract: `contract/auth/verify/authz-check.md`."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from centarisone.core.errors import CentarisoneError
from centarisone.core.http import MAX_ANSWER_BYTES, HttpPostJsonBearer
from centarisone.core.provider import checked_issuer
from centarisone.core.safe_call import safe_call
from centarisone.core.text import parse_json

# Anything else cannot be a token, and must not reach a header.
_VISIBLE_ASCII = re.compile(r"[!-~]+")


class Reason(StrEnum):
    """`reason` the response gives for an allow/deny decision."""

    ROLE = "role"
    POLICY = "policy"
    DENIED_BY_POLICY = "denied_by_policy"
    NO_GRANT = "no_grant"


@dataclass(frozen=True)
class Decision:
    """Read `allowed`. The decision itself is not a condition, so a denial cannot pass for a yes."""

    allowed: bool
    reason: Reason
    # The role key or policy name. `None` for `no_grant`.
    by: str | None = None

    def __bool__(self) -> bool:
        raise TypeError("a Decision is not a condition: read decision.allowed")


@dataclass(frozen=True)
class Resource:
    """Resource attributes a product passes through untouched; `authz/check` interprets
    them."""

    kind: str
    id: str
    attributes: dict[str, Any] = field(default_factory=dict)


class CheckError(CentarisoneError):
    """Base for an answer of the permission check that is not a decision."""


class Unauthorized(CheckError):
    """HTTP 401: the bearer token is invalid or expired."""

    def __init__(self) -> None:
        super().__init__("the access token is invalid or expired")


class Forbidden(CheckError):
    """HTTP 403: no organization selected, or access to it has ended."""

    def __init__(self) -> None:
        super().__init__("no organization selected, or access to it has ended")


class Unexpected(CheckError):
    """Anything else: a status this client doesn't know how to read as a decision, or a 200
    whose body isn't the envelope this client expects."""

    def __init__(self, status: int, detail: str) -> None:
        self.status = status
        self.detail = detail
        super().__init__(f"unexpected response (status {status}): {detail}")


def decode_response(status: int, body: str) -> Decision:
    if status == 401:
        raise Unauthorized
    if status == 403:
        raise Forbidden
    if status != 200:
        raise Unexpected(status, "non-decision status")

    if len(body) > MAX_ANSWER_BYTES:
        raise Unexpected(status, "the answer is too large")

    envelope = parse_json(body)
    if not isinstance(envelope, dict) or (envelope.get("type"), envelope.get("code")) != (
        "success",
        "success",
    ):
        raise Unexpected(status, "not the envelope of a success")
    data = envelope.get("data")
    if not isinstance(data, dict):
        raise Unexpected(status, "no decision in the envelope")

    allowed, reason, by = data.get("allowed"), data.get("reason"), data.get("by")
    if not isinstance(allowed, bool) or reason not in list(Reason):
        raise Unexpected(status, "the decision does not parse")
    if allowed != (reason in (Reason.ROLE, Reason.POLICY)):
        raise Unexpected(status, "the decision contradicts its reason")

    named = isinstance(by, str) and reason != Reason.NO_GRANT
    return Decision(allowed=allowed, reason=Reason(reason), by=by if named else None)


def check_permission(
    http_post_json_bearer: HttpPostJsonBearer,
    issuer_url: str,
    access_token: str,
    permission: str,
    resource: Resource | None = None,
    context: dict[str, Any] | None = None,
) -> Decision:
    """POSTs to `<issuer_url>/api/v1/authz/check`. `issuer_url` is `https`, except on this
    machine. `HttpTransport().post_json_bearer` is a ready first argument. Raises a
    `CheckError`, or `Unavailable` when there was no answer."""
    issuer = checked_issuer(issuer_url)
    if not isinstance(access_token, str) or not _VISIBLE_ASCII.fullmatch(access_token):
        raise Unauthorized
    request: dict[str, Any] = {"permission": permission}
    if resource is not None:
        request["resource"] = {"type": resource.kind, "id": resource.id, "attributes": resource.attributes}
    if context is not None:
        request["context"] = context
    url = f"{issuer}/api/v1/authz/check"
    status, resp_body = safe_call(http_post_json_bearer, url, access_token, json.dumps(request))
    return decode_response(status, resp_body)

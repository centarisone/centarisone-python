"""A thin client for `POST /api/v1/authz/check`. Contract: `contract/auth/verify/authz-check.md`."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from centarisone.core.errors import CentarisoneError
from centarisone.core.http import MAX_ANSWER_BYTES, HttpPostJsonBearer
from centarisone.core.safe_call import safe_call
from centarisone.core.text import parse_json

# RFC 6750 section 2.1. Anything else cannot be a token, and must not reach a header.
_BEARER_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+=*")


class Reason(StrEnum):
    """`reason` the response gives for an allow/deny decision."""

    ROLE = "role"
    POLICY = "policy"
    DENIED_BY_POLICY = "denied_by_policy"
    NO_GRANT = "no_grant"


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: Reason
    # The role key or policy name, when `reason` is `role` or `policy`.
    by: str | None = None


@dataclass(frozen=True)
class Resource:
    """Resource attributes a product passes through untouched; `authz/check` interprets
    them."""

    kind: str
    id: str
    attributes: dict[str, Any]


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
    data = envelope.get("data") if isinstance(envelope, dict) else None
    if not isinstance(data, dict):
        raise Unexpected(status, "no decision in the envelope")

    allowed, reason, by = data.get("allowed"), data.get("reason"), data.get("by")
    if not isinstance(allowed, bool) or reason not in list(Reason) or not isinstance(by, str | None):
        raise Unexpected(status, "the decision does not parse")

    return Decision(allowed=allowed, reason=Reason(reason), by=by)


def check_permission(
    http_post_json_bearer: HttpPostJsonBearer,
    issuer_url: str,
    access_token: str,
    permission: str,
    resource: Resource,
    context: dict[str, Any],
) -> Decision:
    """POSTs to `<issuer_url>/api/v1/authz/check`. `issuer_url` has no trailing slash
    requirement. `HttpTransport().post_json_bearer` is a ready first argument. Raises a
    `CheckError`, or `Unavailable` when there was no answer."""
    if not _BEARER_TOKEN.fullmatch(access_token):
        raise Unauthorized
    body = json.dumps(
        {
            "permission": permission,
            "resource": {"type": resource.kind, "id": resource.id, "attributes": resource.attributes},
            "context": context,
        }
    )
    url = f"{issuer_url.rstrip('/')}/api/v1/authz/check"
    status, resp_body = safe_call(http_post_json_bearer, url, access_token, body)
    return decode_response(status, resp_body)

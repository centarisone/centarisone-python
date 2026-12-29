"""The claims of centarisone's tokens. They mirror centarisone's own `AccessClaims` and `IdClaims`
exactly: never invent a claim not in that contract."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

_REQUIRED_TEXT = ("iss", "sub", "aud", "jti", "client_id", "scope", "sid")
_REQUIRED_NUMBERS = ("exp", "iat")
_REQUIRED_FIELDS = _REQUIRED_TEXT + _REQUIRED_NUMBERS
_NOT_EMPTY = ("sub", "client_id")
_OPTIONAL_TEXT = ("email", "name", "org_id")
_OPTIONAL_TEXTS = ("roles", "permissions")


def is_number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def is_later(value: object, now: float) -> bool:
    """For `exp`: a number later than now, without leeway."""
    return isinstance(value, int | float) and is_number(value) and value > now


def is_started(claims: dict[str, Any], now: float) -> bool:
    """`nbf`, when it is there, is a number not later than now."""
    return "nbf" not in claims or (is_number(claims["nbf"]) and claims["nbf"] <= now)


def _texts(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


@dataclass(frozen=True)
class AccessClaims:
    """The claims of an access token. `roles` and `permissions` hold the grants without a
    condition, for the organization in `org_id`, as they were when the token was issued. A
    permission that a deny policy takes away is still there, and a grant with a condition is not:
    a project that uses either asks `check_permission`."""

    iss: str
    sub: str
    aud: str
    exp: int
    iat: int
    jti: str
    client_id: str
    scope: str
    sid: str
    email: str | None = None
    name: str | None = None
    org_id: str | None = None
    roles: list[str] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)
    nbf: int | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AccessClaims:
        missing = [f for f in _REQUIRED_FIELDS if f not in data]
        if missing:
            raise ValueError(f"claims missing required field(s): {missing}")
        wrong = [f for f in _REQUIRED_TEXT if not isinstance(data[f], str)]
        wrong += [f for f in _REQUIRED_NUMBERS if not is_number(data[f])]
        wrong += [f for f in _NOT_EMPTY if data[f] == ""]
        wrong += [f for f in _OPTIONAL_TEXT if f in data and not isinstance(data[f], str)]
        wrong += [f for f in _OPTIONAL_TEXTS if f in data and not _texts(data[f])]
        if wrong:
            raise ValueError(f"claims empty or of the wrong type: {wrong}")
        return cls(
            iss=data["iss"],
            sub=data["sub"],
            aud=data["aud"],
            exp=data["exp"],
            iat=data["iat"],
            jti=data["jti"],
            client_id=data["client_id"],
            scope=data["scope"],
            sid=data["sid"],
            email=data.get("email"),
            name=data.get("name"),
            org_id=data.get("org_id"),
            roles=list(data.get("roles", [])),
            permissions=list(data.get("permissions", [])),
            nbf=data.get("nbf"),
        )


@dataclass(frozen=True)
class Organization:
    organization_number: str
    slug: str
    name: str


@dataclass(frozen=True)
class IdClaims:
    """The claims of an ID token that passed every check of `verify_id_token`. An optional claim
    that is absent or of another type than expected is `None`."""

    iss: str
    sub: str
    aud: str
    exp: int
    nonce: str = field(repr=False)
    iat: int | None = None
    auth_time: int | None = None
    sid: str | None = None
    email: str | None = None
    email_verified: bool | None = None
    name: str | None = None
    org_id: str | None = None
    # What the person can pick from, so a product can show an organization switch.
    # Empty when the claim is absent.
    organizations: list[Organization] = field(default_factory=list)
    nbf: int | None = None

    @classmethod
    def from_checked(cls, data: dict[str, Any]) -> IdClaims:
        def text(name: str) -> str | None:
            value = data.get(name)
            return value if isinstance(value, str) else None

        def number(name: str) -> int | None:
            value = data.get(name)
            return value if is_number(value) else None

        verified = data.get("email_verified")
        return cls(
            iss=data["iss"],
            sub=data["sub"],
            aud=data["aud"],
            exp=data["exp"],
            nonce=data["nonce"],
            iat=number("iat"),
            auth_time=number("auth_time"),
            sid=text("sid"),
            email=text("email"),
            email_verified=verified if isinstance(verified, bool) else None,
            name=text("name"),
            org_id=text("org_id"),
            organizations=_organizations(data.get("organizations")),
            nbf=number("nbf"),
        )


def _organizations(value: object) -> list[Organization]:
    names = ("organization_number", "slug", "name")
    if not isinstance(value, list):
        return []
    if not all(isinstance(o, dict) and all(isinstance(o.get(n), str) for n in names) for o in value):
        return []
    return [Organization(**{n: o[n] for n in names}) for o in value]

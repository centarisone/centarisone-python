"""The claims of centarisone's tokens. They mirror centarisone's own `AccessClaims` and `IdClaims`
exactly: never invent a claim not in that contract."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

_REQUIRED_TEXT = ("iss", "sub", "aud", "jti", "client_id", "scope", "sid")
_REQUIRED_NUMBERS = ("exp", "iat")
_REQUIRED_FIELDS = _REQUIRED_TEXT + _REQUIRED_NUMBERS


def is_number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _texts(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


@dataclass(frozen=True)
class AccessClaims:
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

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AccessClaims:
        missing = [f for f in _REQUIRED_FIELDS if f not in data]
        if missing:
            raise ValueError(f"claims missing required field(s): {missing}")
        wrong = [f for f in _REQUIRED_TEXT if not isinstance(data[f], str)]
        wrong += [f for f in _REQUIRED_NUMBERS if not is_number(data[f])]
        wrong += [f for f in ("email", "name", "org_id") if not isinstance(data.get(f), str | None)]
        wrong += [f for f in ("roles", "permissions") if not _texts(data.get(f, []))]
        if wrong:
            raise ValueError(f"claims of the wrong type: {wrong}")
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
        )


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
    organizations: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_checked(cls, data: dict[str, Any]) -> IdClaims:
        def text(name: str) -> str | None:
            value = data.get(name)
            return value if isinstance(value, str) else None

        def number(name: str) -> int | None:
            value = data.get(name)
            return value if is_number(value) else None

        verified = data.get("email_verified")
        organizations = data.get("organizations")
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
            organizations=[o for o in organizations if isinstance(o, dict)]
            if isinstance(organizations, list)
            else [],
        )

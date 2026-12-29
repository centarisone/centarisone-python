"""The pure, network-free half of token checking: does a compact JWT's signature verify under
RS256 against a JWK Set? Contract: `contract/auth/core/jwt-verify.md`. No claim (`exp`, `iss`, `typ`,
...) is checked here: that's a caller's business rule (see `centarisone.verify`,
`centarisone.pkce`).

Dependency note: uses PyJWT (`pyjwt[crypto]`, which pulls in `cryptography`) for header
decoding and RS256 signature verification, with `algorithms` pinned explicitly to `["RS256"]`.
This is the algorithm-confusion guard the contract calls out; `none` and HS256 are never accepted.
Only PyJWT's signature layer is used, because its claim checks differ from version to version.
"""

from __future__ import annotations

import binascii
import re
from base64 import urlsafe_b64decode, urlsafe_b64encode
from dataclasses import dataclass, field
from typing import Any

import jwt as pyjwt

from .jwks import JwkSet
from .text import parse_json

_SUPPORTED_ALG = "RS256"
# `\Z`, since `$` lets a line break at the end through.
_COMPACT_JWT = re.compile(r"([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]*)\Z")


@dataclass(frozen=True)
class JwtOutcome:
    """The result of checking one token's signature. Deliberately not an exception: every
    outcome here is an ordinary verification result a caller must branch on, not an
    exceptional failure (I/O, parse-of-a-document-we-trust) like the errors in
    `centarisone.core.errors`."""

    outcome: str  # "ok" | "unknown_kid" | "unsupported_alg" | "bad_signature" | "malformed"
    kid: str | None = None
    # The header's `typ`, if present (e.g. "at+jwt" for a centarisone access token, "JWT" for
    # an ID token). A caller distinguishing token types needs this, and it lives in the
    # header, not the claims.
    typ: str | None = None
    claims: dict[str, Any] | None = field(default=None, repr=False)

    @property
    def ok(self) -> bool:
        return self.outcome == "ok"


def _decode(segment: str) -> bytes | None:
    """`None` also when unused last bits are set, since the same token would have many spellings."""
    try:
        value = urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except binascii.Error:
        return None
    return value if urlsafe_b64encode(value).rstrip(b"=") == segment.encode() else None


def _json_object(segment: str) -> dict[str, Any] | None:
    decoded = _decode(segment)
    value = None if decoded is None else parse_json(decoded)
    return value if isinstance(value, dict) else None


def _parse(token: str) -> tuple[dict[str, Any], dict[str, Any]] | str:
    """The header and claims, not verified, or the outcome that needs no key to decide."""
    segments = _COMPACT_JWT.match(token) if isinstance(token, str) else None
    if segments is None or _decode(segments[3]) is None:
        return "malformed"
    header, claims = _json_object(segments[1]), _json_object(segments[2])
    # RFC 7515 4.1.11: an extension that is not understood must be refused, and none is.
    if header is None or claims is None or "crit" in header:
        return "malformed"
    if not isinstance(header.get("kid", ""), str):
        return "malformed"
    return (header, claims) if header.get("alg") == _SUPPORTED_ALG else "unsupported_alg"


def header_kid(token: str) -> str | None:
    """Reads the `kid` out of a token's header. A caller uses this to decide which key to fetch
    (e.g. through `CachedJwks.find`) before calling `verify_signature` with a set containing just
    that key. `None` when no key could make the token valid, so that it never causes a fetch."""
    parsed = _parse(token)
    return None if isinstance(parsed, str) else parsed[0].get("kid")


def verify_signature(token: str, jwks: JwkSet) -> JwtOutcome:
    parsed = _parse(token)
    if isinstance(parsed, str):
        return JwtOutcome(outcome=parsed)
    header, claims = parsed

    kid = header.get("kid")
    jwk = jwks.find(kid) if kid is not None else None
    if jwk is None:
        return JwtOutcome(outcome="unknown_kid")

    try:
        pyjwt.PyJWS().decode(token, key=jwk.public_key(), algorithms=[_SUPPORTED_ALG])
    except pyjwt.exceptions.InvalidSignatureError:
        return JwtOutcome(outcome="bad_signature")
    except (pyjwt.exceptions.PyJWTError, ValueError):
        return JwtOutcome(outcome="malformed")

    typ = header.get("typ")
    # A `typ` that is there but is no text must not look like an absent one.
    typ = typ if isinstance(typ, str) or "typ" not in header else ""
    return JwtOutcome(outcome="ok", kid=kid, typ=typ, claims=claims)

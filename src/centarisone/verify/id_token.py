"""Checking the ID token of a sign-in. Contract: `contract/auth/verify/id-token.md`."""

from __future__ import annotations

from enum import StrEnum

from centarisone.core.errors import SignInError
from centarisone.core.jwks import JwkSet
from centarisone.core.jwt import verify_signature
from centarisone.core.text import same_secret

from .claims import IdClaims, is_later, is_started


class IdTokenReason(StrEnum):
    SIGNATURE = "signature"
    WRONG_TYP = "wrong_typ"
    WRONG_ISSUER = "wrong_issuer"
    WRONG_AUDIENCE = "wrong_audience"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    WRONG_NONCE = "wrong_nonce"
    NO_SUBJECT = "no_subject"


class IdTokenInvalid(SignInError):
    """The ID token was refused. `reason` is the first check that failed."""

    def __init__(self, reason: IdTokenReason) -> None:
        self.reason = reason
        super().__init__(f"id token rejected: {reason.value}")


class NonceMismatch(IdTokenInvalid):
    def __init__(self) -> None:
        super().__init__(IdTokenReason.WRONG_NONCE)


def verify_id_token(
    token: str, jwks: JwkSet, configured_issuer: str, client_id: str, nonce: str, now: float
) -> IdClaims:
    """The pure rule, independent of fetching. `now` is in unix seconds."""
    outcome = verify_signature(token, jwks)
    if outcome.claims is None:
        raise IdTokenInvalid(IdTokenReason.SIGNATURE)
    if outcome.typ is not None and outcome.typ != "JWT":
        raise IdTokenInvalid(IdTokenReason.WRONG_TYP)

    claims = outcome.claims
    if claims.get("iss") != configured_issuer:
        raise IdTokenInvalid(IdTokenReason.WRONG_ISSUER)
    if claims.get("aud") != client_id:
        raise IdTokenInvalid(IdTokenReason.WRONG_AUDIENCE)
    if not is_later(claims.get("exp"), now):
        raise IdTokenInvalid(IdTokenReason.EXPIRED)
    if not is_started(claims, now):
        raise IdTokenInvalid(IdTokenReason.NOT_YET_VALID)
    if not same_secret(claims.get("nonce"), nonce):
        raise NonceMismatch
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise IdTokenInvalid(IdTokenReason.NO_SUBJECT)
    return IdClaims.from_checked(claims)

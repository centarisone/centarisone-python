"""Verifying a centarisone access token. Contract: `contract/auth/verify/access-token.md`."""

from __future__ import annotations

import time
from enum import StrEnum

from centarisone.core.errors import CentarisoneError, InvalidArgument
from centarisone.core.http import HttpGet, HttpTransport
from centarisone.core.jwks import JwkSet
from centarisone.core.jwt import verify_signature as core_verify_signature
from centarisone.core.provider import JWKS_CACHE_TTL_SECS as JWKS_CACHE_TTL_SECS
from centarisone.core.provider import Provider

from .claims import AccessClaims, is_later, is_started

# RFC 9068: a centarisone access token's JWT header `typ`.
ACCESS_TOKEN_TYP = "at+jwt"


class RejectReason(StrEnum):
    SIGNATURE = "signature"
    WRONG_TYP = "wrong_typ"
    WRONG_ISSUER = "wrong_issuer"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    # `aud` is the token's project number. A correctly-signed token issued for a different
    # project must not verify here: cross-project audience confusion.
    WRONG_AUDIENCE = "wrong_audience"
    # The signature verified and `typ` was right, but the claims don't deserialize as
    # `AccessClaims` at all (a required field is missing, or of the wrong type).
    MALFORMED_CLAIMS = "malformed_claims"
    # From the web client only: the token is for another application, or for another subject than
    # the ID token (or, for `client_credentials`, than the application itself).
    WRONG_CLIENT = "wrong_client"
    WRONG_SUBJECT = "wrong_subject"


class VerifyError(CentarisoneError):
    """The access token was refused. `reason` is the check that failed."""

    def __init__(self, reason: RejectReason) -> None:
        self.reason = reason
        super().__init__(f"token rejected: {reason.value}")


def verify_with_jwks(
    token: str,
    jwks: JwkSet,
    configured_issuer: str,
    expected_audience: str,
    now: float,
) -> AccessClaims:
    """The pure rule, independent of fetching: given a JWK Set that already contains the right
    key (or doesn't), does this token verify as a centarisone access token right now, for
    `expected_audience` (the consuming product's project number)?"""
    outcome = core_verify_signature(token, jwks)
    if outcome.claims is None:
        raise VerifyError(RejectReason.SIGNATURE)

    if outcome.typ != ACCESS_TOKEN_TYP:
        raise VerifyError(RejectReason.WRONG_TYP)

    claims = outcome.claims
    if claims.get("iss") != configured_issuer:
        raise VerifyError(RejectReason.WRONG_ISSUER)
    if claims.get("aud") != expected_audience:
        raise VerifyError(RejectReason.WRONG_AUDIENCE)
    if not is_later(claims.get("exp"), now):
        raise VerifyError(RejectReason.EXPIRED)
    if not is_started(claims, now):
        raise VerifyError(RejectReason.NOT_YET_VALID)

    try:
        return AccessClaims.from_dict(claims)
    except ValueError as e:
        raise VerifyError(RejectReason.MALFORMED_CLAIMS) from e


class Verifier:
    """Verifies centarisone access tokens against a live issuer: discovery is read on
    first use, and the JWKS is cached (bounded TTL, refreshed on an unknown `kid`). Safe to share
    between threads."""

    def __init__(self, issuer_url: str, audience: str, http_get: HttpGet | None = None) -> None:
        if not isinstance(audience, str) or not audience.strip():
            raise InvalidArgument("the audience is empty")
        self._provider = Provider(issuer_url, http_get or HttpTransport().get)
        self._audience = audience

    def verify_access_token(self, token: str) -> AccessClaims:
        """Raises `VerifyError` when the token is refused, and `CoreError` when it could not be
        checked: an API answers 401 to the first and 503 to the second."""
        jwks = self._provider.keys_for(token)
        return verify_with_jwks(token, jwks, self._provider.issuer, self._audience, time.time())

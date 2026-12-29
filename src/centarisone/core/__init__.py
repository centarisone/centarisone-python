"""Shared plumbing for `centarisone.verify` and `centarisone.pkce`: OIDC discovery, JWKS
fetch/cache with refresh-on-unknown-`kid`, and JWT signature verification. Not meant to be
used directly by products.

The parsing and crypto here is testable with fixture JSON and no network. A caller can supply its
own fetch callable; the default is `HttpTransport`.
"""

from .discovery import Discovery, parse_discovery
from .errors import (
    AnswerTooLarge,
    CentarisoneError,
    CoreError,
    DiscoveryError,
    HttpStatusError,
    InvalidArgument,
    IssuerMismatchError,
    JwksError,
    Unavailable,
    UnknownKidError,
)
from .http import HttpTransport
from .jwks import CachedJwks, Jwk, JwkSet
from .jwt import JwtOutcome, header_kid, verify_signature

__all__ = [
    "AnswerTooLarge",
    "CachedJwks",
    "CentarisoneError",
    "CoreError",
    "Discovery",
    "DiscoveryError",
    "HttpStatusError",
    "HttpTransport",
    "InvalidArgument",
    "IssuerMismatchError",
    "Jwk",
    "JwkSet",
    "JwksError",
    "JwtOutcome",
    "Unavailable",
    "UnknownKidError",
    "header_kid",
    "parse_discovery",
    "verify_signature",
]

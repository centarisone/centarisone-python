"""OIDC Authorization Code + PKCE (S256) client for public/native clients that cannot hold a
secret."""

from centarisone._sign_in import LoginAttempt
from centarisone.core.errors import (
    AttemptMismatch,
    CallbackIssuerMismatch,
    InvalidClient,
    InvalidGrant,
    MalformedTokenResponse,
    MissingIdToken,
    StateMismatch,
    Unavailable,
    UnexpectedAnswer,
)
from centarisone.verify.id_token import IdTokenInvalid, IdTokenReason, NonceMismatch

from .challenge import code_challenge_s256, generate_code_verifier, generate_opaque_token
from .flow import (
    LocalhostRedirect,
    NonLoopbackRedirect,
    PkceClient,
    PkceError,
    TokenSet,
)
from .redirect import allows_redirect, is_literal_localhost, is_loopback_http_uri

__all__ = [
    "AttemptMismatch",
    "CallbackIssuerMismatch",
    "IdTokenInvalid",
    "IdTokenReason",
    "InvalidClient",
    "InvalidGrant",
    "LocalhostRedirect",
    "LoginAttempt",
    "MalformedTokenResponse",
    "MissingIdToken",
    "NonLoopbackRedirect",
    "NonceMismatch",
    "PkceClient",
    "PkceError",
    "StateMismatch",
    "TokenSet",
    "Unavailable",
    "UnexpectedAnswer",
    "allows_redirect",
    "code_challenge_s256",
    "generate_code_verifier",
    "generate_opaque_token",
    "is_literal_localhost",
    "is_loopback_http_uri",
]

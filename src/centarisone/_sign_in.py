"""What the desktop client and the web client share."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlencode

from centarisone.core.errors import (
    AnswerTooLarge,
    CallbackIssuerMismatch,
    InvalidArgument,
    InvalidClient,
    InvalidGrant,
    MalformedTokenResponse,
    StateMismatch,
    Unavailable,
    UnexpectedAnswer,
)
from centarisone.core.http import MAX_ANSWER_BYTES, HttpGet
from centarisone.core.provider import Provider, same_issuer
from centarisone.core.safe_call import safe_call
from centarisone.core.text import parse_json, parse_url, same_secret
from centarisone.verify.claims import IdClaims
from centarisone.verify.id_token import verify_id_token

LOCAL_HOSTS = ("127.0.0.1", "::1", "localhost")

# RFC 6749, 7009 and 8707. An error shows no other text, since the server could echo what it got.
_OAUTH_ERRORS = frozenset(
    {
        "invalid_request",
        "invalid_client",
        "invalid_grant",
        "invalid_scope",
        "invalid_target",
        "unauthorized_client",
        "unsupported_grant_type",
        "unsupported_token_type",
        "access_denied",
        "server_error",
        "temporarily_unavailable",
    }
)


@dataclass(slots=True, repr=False)
class LoginAttempt:
    """One in-flight login. Hold this between `begin_login` and the matching `exchange_code`: it
    carries the `code_verifier` and `nonce` the exchange needs, and the `state`/`redirect_uri`
    that go through the browser redirect unchanged. All but `redirect_uri` are secrets."""

    state: str
    nonce: str
    code_verifier: str
    redirect_uri: str
    # Open this in the browser to start the login. It holds `state` and `nonce`.
    authorize_url: str

    def to_dict(self) -> dict[str, str]:
        """For storing the attempt until the callback. It holds the secrets in plain text."""
        return {
            "state": self.state,
            "nonce": self.nonce,
            "code_verifier": self.code_verifier,
            "redirect_uri": self.redirect_uri,
            "authorize_url": self.authorize_url,
        }

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> LoginAttempt:
        """The attempt that `to_dict` was made from."""
        names = ("state", "nonce", "code_verifier", "redirect_uri", "authorize_url")
        if not isinstance(data, dict) or not all(isinstance(data.get(n), str) and data[n] for n in names):
            raise InvalidArgument("not a stored login attempt")
        return cls(**{n: data[n] for n in names})

    def __repr__(self) -> str:
        return "LoginAttempt(<redacted>)"


@dataclass(frozen=True, repr=False)
class TokenAnswer:
    access_token: str
    id_token: str | None
    refresh_token: str | None
    expires_in: int | None

    def __repr__(self) -> str:
        return "TokenAnswer(<redacted>)"


def sign_in_provider(issuer_url: str, http_get: HttpGet) -> Provider:
    parts = parse_url(issuer_url)
    if parts is None or parts.query:
        raise InvalidArgument("the issuer is not an https address")
    if parts.scheme != "https" and parts.hostname not in LOCAL_HOSTS:
        raise InvalidArgument("the issuer must use https, except on this machine")
    return Provider(issuer_url, lambda url: safe_call(http_get, url))


def with_query(endpoint: str, params: dict[str, str]) -> str:
    return f"{endpoint}{'&' if '?' in endpoint else '?'}{urlencode(params)}"


def check_callback(attempt: LoginAttempt, state: object, iss: str | None, issuer_url: str) -> None:
    """Runs before any request."""
    if not same_secret(state, attempt.state):
        raise StateMismatch
    if iss is not None and not (isinstance(iss, str) and same_issuer(iss, issuer_url)):
        raise CallbackIssuerMismatch


def post_once(post: Callable[[], tuple[int, str]]) -> tuple[int, str]:
    """Sends one request and never a second one. Raises for every answer other than 200."""
    try:
        status, body = safe_call(post)
    except AnswerTooLarge:
        raise UnexpectedAnswer("larger than 1 MiB") from None
    if status == 429 or status >= 500:
        raise Unavailable(f"status {status}", status)
    if len(body) > MAX_ANSWER_BYTES:
        raise UnexpectedAnswer("larger than 1 MiB", status)
    if status == 200:
        return status, body

    document = parse_json(body) if 400 <= status < 500 else None
    code = document.get("error") if isinstance(document, dict) else None
    if code == "invalid_grant":
        raise InvalidGrant
    if code == "invalid_client":
        raise InvalidClient
    known = code if isinstance(code, str) and code in _OAUTH_ERRORS else None
    raise UnexpectedAnswer(f"status {status}" + (f" ({known})" if known else ""), status, known)


def post_for_tokens(post: Callable[[], tuple[int, str]]) -> TokenAnswer:
    _, body = post_once(post)
    document = parse_json(body)
    if not isinstance(document, dict):
        raise MalformedTokenResponse

    access_token = document.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise MalformedTokenResponse("no access token")
    token_type = document.get("token_type")
    if not isinstance(token_type, str) or token_type.lower() != "bearer":
        raise MalformedTokenResponse("the token type is not Bearer")
    id_token, refresh_token = document.get("id_token"), document.get("refresh_token")
    if not isinstance(id_token, str | None) or not isinstance(refresh_token, str | None):
        raise MalformedTokenResponse("a token is not text")
    expires_in = document.get("expires_in")
    if not isinstance(expires_in, int | None) or isinstance(expires_in, bool):
        raise MalformedTokenResponse("expires_in is not a number")
    return TokenAnswer(access_token, id_token or None, refresh_token or None, expires_in)


def check_id_token(provider: Provider, token: str, client_id: str, nonce: str) -> IdClaims:
    issuer = provider.discovery().issuer
    return verify_id_token(token, provider.keys_for(token), issuer, client_id, nonce, time.time())

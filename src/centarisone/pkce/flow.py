"""The Authorization Code + PKCE state machine for a program on the person's own machine:
`begin_login` mints an attempt, `exchange_code` redeems it. Contract:
`contract/auth/pkce/pkce-flow.md`. Never logs a token, code, `state`, or `code_verifier`, not even
in `repr()`, which is why `LoginAttempt` and `TokenSet` override it."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from centarisone._sign_in import (
    LoginAttempt,
    check_callback,
    check_id_token,
    post_for_tokens,
    sign_in_provider,
    with_query,
)
from centarisone.core.errors import InvalidArgument, MissingIdToken, SignInError
from centarisone.core.http import HttpGet, HttpPostForm, HttpTransport
from centarisone.core.provider import JWKS_CACHE_TTL_SECS as JWKS_CACHE_TTL_SECS
from centarisone.verify.claims import IdClaims

from .challenge import code_challenge_s256, generate_code_verifier, generate_opaque_token
from .redirect import is_literal_localhost, is_loopback_http_uri

# The name from centarisone-auth.
PkceError = SignInError


class LocalhostRedirect(InvalidArgument, SignInError):
    def __init__(self) -> None:
        super().__init__(
            "redirect_uri uses the literal hostname localhost; use 127.0.0.1 or ::1 instead (RFC 8252 8.3)"
        )


class NonLoopbackRedirect(InvalidArgument, SignInError):
    """`redirect_uri` is neither `http://127.0.0.1` nor `http://[::1]` (any port). Includes a
    fully remote host, `https`, or anything else outside the loopback allowlist."""

    def __init__(self) -> None:
        super().__init__("redirect_uri is not a loopback (127.0.0.1 or ::1) http URI")


@dataclass(slots=True, repr=False)
class TokenSet:
    access_token: str
    id_token: str
    expires_in: int | None
    refresh_token: str | None = None
    id_claims: IdClaims | None = None

    def __repr__(self) -> str:
        return (
            f"TokenSet(access_token=<redacted>, "
            f"refresh_token={'<redacted>' if self.refresh_token else None}, "
            f"id_token=<redacted>, expires_in={self.expires_in})"
        )


class PkceClient:
    """Authorization Code + PKCE S256 client for one centarisone issuer/client_id pair. Holds
    no token itself, and never takes a secret. Discovery runs once at construction. Safe to share
    between threads."""

    def __init__(
        self,
        issuer_url: str,
        client_id: str,
        http_get: HttpGet | None = None,
        http_post_form: HttpPostForm | None = None,
    ) -> None:
        transport = HttpTransport()
        self._client_id = client_id
        self._http_post_form = http_post_form or transport.post_form
        self._provider = sign_in_provider(issuer_url, http_get or transport.get)
        self._provider.discovery()

    def begin_login(self, redirect_uri: str, scopes: Sequence[str]) -> LoginAttempt:
        """`redirect_uri` must be a loopback URI using the literal IP (`127.0.0.1`/`::1`),
        never `localhost` (`contract/auth/pkce/redirect-uri.md`)."""
        if is_literal_localhost(redirect_uri):
            raise LocalhostRedirect
        if not is_loopback_http_uri(redirect_uri):
            raise NonLoopbackRedirect

        state = generate_opaque_token()
        nonce = generate_opaque_token()
        code_verifier = generate_code_verifier(64)
        params = {
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge_s256(code_verifier),
            "code_challenge_method": "S256",
        }
        return LoginAttempt(
            state=state,
            nonce=nonce,
            code_verifier=code_verifier,
            redirect_uri=redirect_uri,
            authorize_url=with_query(self._provider.discovery().authorization_endpoint, params),
        )

    def exchange_code(
        self, attempt: LoginAttempt, code: str, returned_state: str, iss: str | None = None
    ) -> TokenSet:
        """Rejects a wrong `state`, or the `iss` of another issuer, *before* any network call
        (`contract/auth/pkce/pkce-flow.md`). Pass `iss` when the callback has it."""
        check_callback(attempt, returned_state, iss, self._provider.issuer_url)

        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": attempt.redirect_uri,
            "code_verifier": attempt.code_verifier,
            "client_id": self._client_id,
        }
        token_endpoint = self._provider.discovery().token_endpoint
        # A code works once, so it is not spent while the keys to check the answer cannot be had.
        self._provider.keys.warm()
        answer = post_for_tokens(lambda: self._http_post_form(token_endpoint, form))
        if answer.id_token is None:
            raise MissingIdToken
        id_claims = check_id_token(self._provider, answer.id_token, self._client_id, attempt.nonce)
        return TokenSet(
            access_token=answer.access_token,
            refresh_token=answer.refresh_token,
            id_token=answer.id_token,
            expires_in=answer.expires_in,
            id_claims=id_claims,
        )

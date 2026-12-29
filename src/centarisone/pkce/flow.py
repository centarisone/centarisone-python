"""The Authorization Code + PKCE state machine for a program on the person's own machine:
`begin_login` mints an attempt, `exchange_code` redeems it. Contract:
`contract/auth/pkce/pkce-flow.md`. Never logs a token, code, `state`, or `code_verifier`, not even
in `repr()`, which is why `LoginAttempt` and `TokenSet` override it."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from centarisone._sign_in import (
    LoginAttempt,
    after_sending,
    check_callback,
    check_code,
    check_id_token,
    is_usable,
    post_for_tokens,
    scope_text,
    with_query,
)
from centarisone.core.errors import InvalidArgument, MissingIdToken, SignInError
from centarisone.core.http import HttpGet, HttpPostForm, HttpTransport
from centarisone.core.provider import JWKS_CACHE_TTL_SECS as JWKS_CACHE_TTL_SECS
from centarisone.core.provider import Provider
from centarisone.verify.claims import IdClaims

from .challenge import code_challenge_s256, generate_code_verifier, generate_opaque_token
from .redirect import is_literal_localhost, is_loopback_http_uri

# The name from centarisone-auth. See `SignInError` for what it does not cover.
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
    no token itself, and never takes a secret. It makes no request until it is used. Safe to
    share between threads."""

    def __init__(
        self,
        issuer_url: str,
        client_id: str,
        http_get: HttpGet | None = None,
        http_post_form: HttpPostForm | None = None,
    ) -> None:
        if not is_usable(client_id):
            raise InvalidArgument("client_id is empty or not text")
        transport = HttpTransport()
        self._client_id = client_id
        self._http_post_form = http_post_form or transport.post_form
        self._provider = Provider(issuer_url, http_get or transport.get)

    def begin_login(self, redirect_uri: str, scopes: Sequence[str] | None = None) -> LoginAttempt:
        """`redirect_uri` must be a loopback URI using the literal IP (`127.0.0.1`/`::1`),
        never `localhost` (`contract/auth/pkce/redirect-uri.md`)."""
        if is_literal_localhost(redirect_uri):
            raise LocalhostRedirect
        if not is_loopback_http_uri(redirect_uri):
            raise NonLoopbackRedirect
        scope = scope_text(scopes)

        state = generate_opaque_token()
        nonce = generate_opaque_token()
        code_verifier = generate_code_verifier(64)
        params = {
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": redirect_uri,
            "scope": scope,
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
            issuer=self._provider.issuer_url,
            client_id=self._client_id,
        )

    def check_callback(self, attempt: LoginAttempt, returned_state: str | None, iss: str | None) -> None:
        """For a callback with `error` in place of `code`. Until this passes, ignore the callback
        and keep the attempt."""
        check_callback(attempt, returned_state, iss, self._provider.issuer_url, self._client_id)

    def exchange_code(
        self, attempt: LoginAttempt, code: str, returned_state: str | None, iss: str | None
    ) -> TokenSet:
        """Rejects a wrong `state`, or an `iss` that is missing or of another issuer, *before* any
        network call (`contract/auth/pkce/pkce-flow.md`)."""
        self.check_callback(attempt, returned_state, iss)
        check_code(code)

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
        with after_sending():
            id_claims = check_id_token(self._provider, answer.id_token, self._client_id, attempt.nonce)
        return TokenSet(
            access_token=answer.access_token,
            refresh_token=answer.refresh_token,
            id_token=answer.id_token,
            expires_in=answer.expires_in,
            id_claims=id_claims,
        )

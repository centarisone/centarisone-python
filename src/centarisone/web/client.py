"""The web client. Contract: `contract/auth/pkce/web-client.md`."""

from __future__ import annotations

import base64
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import quote_plus

from centarisone._sign_in import (
    LoginAttempt,
    TokenAnswer,
    after_sending,
    check_callback,
    check_code,
    check_id_token,
    is_usable,
    post_for_tokens,
    post_once,
    scope_text,
    with_query,
)
from centarisone.core.errors import (
    InvalidArgument,
    MalformedTokenResponse,
    MissingEndpoint,
    MissingIdToken,
)
from centarisone.core.http import HttpGet, HttpPostFormAuthorized, HttpTransport
from centarisone.core.provider import LOCAL_HOSTS, Provider
from centarisone.core.text import parse_url, same_secret
from centarisone.pkce.challenge import code_challenge_s256, generate_code_verifier, generate_opaque_token
from centarisone.verify.claims import AccessClaims, IdClaims
from centarisone.verify.token import RejectReason, VerifyError, verify_with_jwks

_SIXTEEN_DIGITS = re.compile(r"[0-9]{16}")


@dataclass(frozen=True, repr=False)
class WebTokens:
    """What a sign-in gave. `refresh_token` is there only when `offline_access` was granted."""

    access_token: str
    id_token: str
    refresh_token: str | None
    expires_in: int | None
    access_claims: AccessClaims
    id_claims: IdClaims

    def __repr__(self) -> str:
        return f"WebTokens(<redacted>, expires_in={self.expires_in})"


@dataclass(frozen=True, repr=False)
class RefreshedTokens:
    """Store `refresh_token` before anything else: the old one is used up."""

    access_token: str
    refresh_token: str
    expires_in: int | None
    access_claims: AccessClaims

    def __repr__(self) -> str:
        return f"RefreshedTokens(<redacted>, expires_in={self.expires_in})"


@dataclass(frozen=True, repr=False)
class ServiceToken:
    """The token of the application's own service account."""

    access_token: str
    expires_in: int | None
    access_claims: AccessClaims

    def __repr__(self) -> str:
        return f"ServiceToken(<redacted>, expires_in={self.expires_in})"


def is_web_redirect_uri(uri: str) -> bool:
    """`https`, or `http` on `127.0.0.1`, `[::1]` or `localhost`. No fragment and no user name."""
    parts = parse_url(uri)
    return parts is not None and (parts.scheme == "https" or parts.hostname in LOCAL_HOSTS)


def _is_sixteen_digits(value: object) -> bool:
    return isinstance(value, str) and _SIXTEEN_DIGITS.fullmatch(value) is not None


def _basic(client_id: str, client_secret: str) -> str:
    pair = f"{quote_plus(client_id)}:{quote_plus(client_secret)}"
    return "Basic " + base64.b64encode(pair.encode("ascii")).decode("ascii")


class _SecretClient:
    """What every client with a secret shares."""

    def __init__(
        self,
        issuer_url: str,
        client_id: str,
        client_secret: str,
        project_number: str,
        http_get: HttpGet | None,
        http_post_form: HttpPostFormAuthorized | None,
    ) -> None:
        if not is_usable(client_id):
            raise InvalidArgument("client_id is empty or not text")
        if not is_usable(client_secret):
            raise InvalidArgument("client_secret is empty or not text")
        if not _is_sixteen_digits(project_number):
            raise InvalidArgument("project_number is not 16 digits")
        transport = HttpTransport()
        self._client_id = client_id
        self._authorization = _basic(client_id, client_secret)
        self._project_number = project_number
        self._provider = Provider(issuer_url, http_get or transport.get)
        self._http_post_form = http_post_form or transport.post_form

    def __repr__(self) -> str:
        name = type(self).__name__
        return f"{name}(issuer_url={self._provider.issuer_url!r}, client_id={self._client_id!r})"

    def client_credentials(self) -> ServiceToken:
        """A checked token for the application's own service account. There is no refresh token: ask
        again before it expires."""
        answer = self._ask_for_tokens({"grant_type": "client_credentials"})
        return ServiceToken(
            access_token=answer.access_token,
            expires_in=answer.expires_in,
            access_claims=self._check_access_token(answer.access_token, subject=self._client_id),
        )

    def _ask_for_tokens(self, form: dict[str, str]) -> TokenAnswer:
        endpoint = self._provider.discovery().token_endpoint
        # Codes and refresh tokens work once, so none is spent while the keys to check the answer
        # cannot be had.
        self._provider.keys.warm()
        return post_for_tokens(lambda: self._http_post_form(endpoint, form, self._authorization))

    def _check_access_token(self, token: str, subject: str | None = None) -> AccessClaims:
        with after_sending():
            jwks = self._provider.keys_for(token, just_issued=True)
        claims = verify_with_jwks(token, jwks, self._provider.issuer, self._project_number, time.time())
        if claims.client_id != self._client_id:
            raise VerifyError(RejectReason.WRONG_CLIENT)
        if subject is not None and claims.sub != subject:
            raise VerifyError(RejectReason.WRONG_SUBJECT)
        return claims


class ServiceClient(_SecretClient):
    """Gets tokens for the service account of an application that signs nobody in, such as a job.
    It keeps no token. Make one and share it between threads."""

    def __init__(
        self,
        *,
        issuer_url: str,
        client_id: str,
        client_secret: str,
        project_number: str,
        http_get: HttpGet | None = None,
        http_post_form: HttpPostFormAuthorized | None = None,
    ) -> None:
        super().__init__(issuer_url, client_id, client_secret, project_number, http_get, http_post_form)


class WebClient(_SecretClient):
    """Signs people in to one application. It makes no request until it is used, stores no token
    and sets no cookie. Make one and share it between threads: it caches discovery and the keys."""

    def __init__(
        self,
        *,
        issuer_url: str,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        project_number: str,
        http_get: HttpGet | None = None,
        http_post_form: HttpPostFormAuthorized | None = None,
    ) -> None:
        super().__init__(issuer_url, client_id, client_secret, project_number, http_get, http_post_form)
        if not is_web_redirect_uri(redirect_uri):
            raise InvalidArgument("redirect_uri must use https, except on this machine")
        self._redirect_uri = redirect_uri

    def is_available(self) -> bool:
        """Asks Centarisone now, for at most 3 seconds. Call it before a sign-in or a sign-out, to
        show a message of your own when it is down. `True` says that Centarisone answers, not that
        it ended a session."""
        return self._provider.is_available()

    def begin_login(
        self,
        *,
        organization_number: str | None = None,
        scopes: Sequence[str] | None = None,
        idp_hint: str | None = None,
        login_hint: str | None = None,
        prompt: str | None = None,
    ) -> LoginAttempt:
        """Send the browser to the attempt's `authorize_url`, and keep the attempt for the
        callback, tied to that browser."""
        if organization_number is not None and not _is_sixteen_digits(organization_number):
            raise InvalidArgument("organization_number is not 16 digits")
        scope = scope_text(scopes)

        state = generate_opaque_token()
        nonce = generate_opaque_token()
        code_verifier = generate_code_verifier()
        params = {
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": self._redirect_uri,
            "scope": scope,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge_s256(code_verifier),
            "code_challenge_method": "S256",
        }
        optional = {
            "organization_number": organization_number,
            "idp_hint": idp_hint,
            "login_hint": login_hint,
            "prompt": prompt,
        }
        params |= {name: value for name, value in optional.items() if value is not None}
        return LoginAttempt(
            state=state,
            nonce=nonce,
            code_verifier=code_verifier,
            redirect_uri=self._redirect_uri,
            authorize_url=with_query(self._provider.discovery().authorization_endpoint, params),
            issuer=self._provider.issuer_url,
            client_id=self._client_id,
        )

    def check_callback(self, attempt: LoginAttempt, state: str | None, iss: str | None) -> None:
        """For a callback with `error` in place of `code`. Until this passes, ignore the callback
        and keep the attempt."""
        check_callback(attempt, state, iss, self._provider.issuer_url, self._client_id)

    def exchange_code(
        self, attempt: LoginAttempt, code: str, state: str | None, iss: str | None
    ) -> WebTokens:
        """Give `code`, `state` and `iss` as the callback has them. A wrong `state`, and an `iss`
        that is missing or wrong, are refused before any request. The code is sent once, whatever
        happens."""
        self.check_callback(attempt, state, iss)
        check_code(code)

        answer = self._ask_for_tokens(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": attempt.redirect_uri,
                "code_verifier": attempt.code_verifier,
            }
        )
        if answer.id_token is None:
            raise MissingIdToken
        with after_sending():
            id_claims = check_id_token(self._provider, answer.id_token, self._client_id, attempt.nonce)
        return WebTokens(
            access_token=answer.access_token,
            id_token=answer.id_token,
            refresh_token=answer.refresh_token,
            expires_in=answer.expires_in,
            access_claims=self._check_access_token(answer.access_token, subject=id_claims.sub),
            id_claims=id_claims,
        )

    def refresh(self, refresh_token: str) -> RefreshedTokens:
        """Sends the refresh token once, whatever happens. Let one refresh run at a time for each
        sign-in: using a refresh token twice ends the whole sign-in."""
        if not is_usable(refresh_token):
            raise InvalidArgument("refresh_token is empty")
        answer = self._ask_for_tokens({"grant_type": "refresh_token", "refresh_token": refresh_token})
        if answer.refresh_token is None:
            raise MalformedTokenResponse("no refresh token")
        if same_secret(answer.refresh_token, refresh_token):
            raise MalformedTokenResponse("the refresh token is the old one")
        return RefreshedTokens(
            access_token=answer.access_token,
            refresh_token=answer.refresh_token,
            expires_in=answer.expires_in,
            access_claims=self._check_access_token(answer.access_token),
        )

    def revoke(self, refresh_token: str) -> None:
        """Ends the refresh token. Sent once."""
        if not is_usable(refresh_token):
            raise InvalidArgument("refresh_token is empty")
        endpoint = self._provider.discovery().revocation_endpoint
        if endpoint is None:
            raise MissingEndpoint("revocation_endpoint")
        form = {"token": refresh_token, "token_type_hint": "refresh_token"}
        post_once(lambda: self._http_post_form(endpoint, form, self._authorization))

    def sign_out_url(
        self, *, id_token: str | None = None, return_to: str | None = None, state: str | None = None
    ) -> str:
        """Send the browser there to end the session at Centarisone. The address holds the ID
        token when one is given, so do not log it."""
        endpoint = self._provider.discovery().end_session_endpoint
        if endpoint is None:
            raise MissingEndpoint("end_session_endpoint")
        optional = {"id_token_hint": id_token, "post_logout_redirect_uri": return_to, "state": state}
        params = {"client_id": self._client_id}
        params |= {name: value for name, value in optional.items() if value is not None}
        return with_query(endpoint, params)

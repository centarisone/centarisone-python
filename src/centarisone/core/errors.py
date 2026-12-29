"""Every exception of the SDK that is shared between its parts. No message holds a token, a code, a
secret or the body of an answer."""

from __future__ import annotations


class CentarisoneError(Exception):
    """Base for every exception this SDK raises."""


class InvalidArgument(CentarisoneError, ValueError):
    """A setting or an argument is wrong. No request was made."""


class CoreError(CentarisoneError):
    """Centarisone could not be asked, or one of its public documents is not usable."""


class DiscoveryError(CoreError):
    """A discovery document failed to parse: not an object, a missing required field, or an
    endpoint that is not on the issuer's origin."""


class JwksError(CoreError):
    """A JWKS document failed to parse."""


class UnknownKidError(CoreError):
    """No key was found for a `kid`, even after one refresh."""

    def __init__(self, kid: str | None) -> None:
        self.kid = kid
        super().__init__(f"no key found for kid {kid!r} after refresh")


class IssuerMismatchError(CoreError):
    """OIDC Discovery 1.0 section 4.3: a discovery document's `issuer` must equal the URL it
    was fetched from."""

    def __init__(self, configured: str, discovered: str) -> None:
        self.configured = configured
        self.discovered = discovered
        super().__init__(
            f"discovery issuer {discovered!r} does not match the configured issuer {configured!r}"
        )


class HttpStatusError(CoreError):
    """Discovery or the key set was answered with a non-2xx status."""

    def __init__(self, url: str, status: int) -> None:
        self.url = url
        self.status = status
        super().__init__(f"http fetch of {url} returned status {status}")


class AnswerTooLarge(CoreError):
    """The answer is larger than the SDK reads."""

    def __init__(self) -> None:
        super().__init__("the answer is larger than 1 MiB")


class Unavailable(CoreError):
    """Centarisone cannot be reached, or answered with 429 or 5xx. `status` is `None` when there
    was no answer."""

    def __init__(self, detail: str, status: int | None = None) -> None:
        self.status: int | None = status
        Exception.__init__(self, f"centarisone is unavailable: {detail}")


class FetchUnavailable(Unavailable, HttpStatusError):
    """`Unavailable` for discovery or the key set. Also an `HttpStatusError`."""

    status: int

    def __init__(self, url: str, status: int) -> None:
        self.url = url
        Unavailable.__init__(self, f"status {status}", status)


class SignInError(CentarisoneError):
    """Base for every failure of a sign-in, a refresh, a revoke or a sign-out."""


class StateMismatch(SignInError):
    """Checked before any network call: a forged or crossed-attempt callback must not spend
    the authorization code."""

    def __init__(self) -> None:
        super().__init__("state does not match the one begin_login generated")


class CallbackIssuerMismatch(SignInError):
    """RFC 9207: the callback's `iss` is not the configured issuer. No request was made."""

    def __init__(self) -> None:
        super().__init__("the callback came from another issuer")


class InvalidGrant(SignInError):
    """The code or refresh token is used, expired or revoked. The person signs in again."""

    def __init__(self) -> None:
        super().__init__("the sign-in has ended or its code was used (invalid_grant)")


class InvalidClient(SignInError):
    """The `client_id` or the client secret is wrong."""

    def __init__(self) -> None:
        super().__init__("the client_id or client secret is wrong (invalid_client)")


class UnexpectedAnswer(SignInError):
    """An answer that is none of the known ones. `error` is the OAuth code when it is a
    registered one."""

    def __init__(self, detail: str, status: int | None = None, error: str | None = None) -> None:
        self.status = status
        self.error = error
        super().__init__(f"unexpected answer: {detail}")


class MalformedTokenResponse(UnexpectedAnswer):
    def __init__(self, detail: str = "token endpoint response was not valid JSON") -> None:
        super().__init__(detail, 200)


class MissingIdToken(UnexpectedAnswer):
    def __init__(self) -> None:
        super().__init__("token endpoint response had no id_token", 200)


class MissingEndpoint(SignInError):
    """Discovery does not name the endpoint this call needs."""

    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__(f"the discovery document has no {name}")

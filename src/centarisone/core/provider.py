"""One issuer: its discovery document and its keys."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

from .discovery import Discovery, parse_discovery
from .errors import (
    AnswerTooLarge,
    CentarisoneError,
    CoreError,
    FetchUnavailable,
    HttpStatusError,
    InvalidArgument,
    IssuerMismatchError,
    Unavailable,
    UnknownKidError,
)
from .http import MAX_ANSWER_BYTES, HttpGet
from .jwks import CachedJwks, JwkSet
from .jwt import header_kid
from .safe_call import safe_call
from .single_flight import SingleFlight
from .text import parse_json, parse_url

LOCAL_HOSTS = ("127.0.0.1", "::1", "localhost")

# A JWKS cache's bounded TTL. 5 minutes matches centarisone's own documented client-side cache.
JWKS_CACHE_TTL_SECS = 300
DISCOVERY_TTL_SECS = 3600
DISCOVERY_RETRY_SECS = 60


def checked_issuer(issuer_url: str) -> str:
    """The issuer without a `/` at the end. `https`, except on this machine."""
    parts = parse_url(issuer_url)
    if parts is None or "?" in issuer_url:
        raise InvalidArgument("the issuer is not an https address")
    if parts.scheme != "https" and parts.hostname not in LOCAL_HOSTS:
        raise InvalidArgument("the issuer must use https, except on this machine")
    return issuer_url.removesuffix("/")


def same_issuer(a: str, b: str) -> bool:
    """Equal as strings, except for one `/` at the end."""
    return a.removesuffix("/") == b.removesuffix("/")


class Provider:
    """Makes no request until something is asked of it. Safe to share between threads."""

    def __init__(
        self, issuer_url: str, http_get: HttpGet, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.issuer_url = checked_issuer(issuer_url)
        self.keys = CachedJwks(JWKS_CACHE_TTL_SECS, self._fetch_keys, clock)
        self._http_get = http_get
        self._clock = clock
        self._lock = threading.Lock()
        self._found: Discovery | None = None
        self._read_again_at = 0.0
        self._flight = SingleFlight[Discovery]()

    def discovery(self) -> Discovery:
        with self._lock:
            found = self._found
            due = found is None or self._clock() >= self._read_again_at
            if due:
                # The others go on with the old document while this caller reads it again.
                self._read_again_at = self._clock() + DISCOVERY_RETRY_SECS
        if found is None:
            return self._flight.run(self._discover)[0]
        if due:
            try:
                return self._read()
            except CentarisoneError:
                with self._lock:
                    self._read_again_at = self._clock() + DISCOVERY_RETRY_SECS
        return found

    @property
    def issuer(self) -> str:
        """The issuer as tokens name it. It never reads discovery: once there are keys, there was a
        document."""
        found = self._found
        return self.issuer_url if found is None else found.issuer

    def keys_for(self, token: str, *, just_issued: bool = False) -> JwkSet:
        """The key that signed `token`, or an empty set when the issuer does not have it.
        `just_issued` is for a token that this process got from the token endpoint itself."""
        kid = header_kid(token)
        if kid is None:
            return JwkSet()
        try:
            return JwkSet(keys=[self.keys.find_issued(kid) if just_issued else self.keys.find(kid)])
        except UnknownKidError:
            return JwkSet()

    def _discover(self) -> Discovery:
        return self._found or self._read()

    def _read(self) -> Discovery:
        found = parse_discovery(self._get_json(f"{self.issuer_url}/.well-known/openid-configuration"))
        # OIDC Discovery 1.0 section 4.3: a response from the wrong (or a compromised) server could
        # otherwise redirect trust elsewhere.
        if not same_issuer(found.issuer, self.issuer_url):
            raise IssuerMismatchError(configured=self.issuer_url, discovered=found.issuer)
        with self._lock:
            self._found = found
            self._read_again_at = self._clock() + DISCOVERY_TTL_SECS
        return found

    def _fetch_keys(self) -> JwkSet:
        jwks_uri = self.discovery().jwks_uri
        try:
            keys = JwkSet.from_dict(self._get_json(jwks_uri))
        except Unavailable:
            raise
        except CoreError as e:
            failure = str(e)
        else:
            if keys.keys:
                return keys
            failure = "the key set has no usable key"
        raise Unavailable(failure, request_sent=False)

    def _get_json(self, url: str) -> Any:
        try:
            status, body = safe_call(self._http_get, url)
        except Unavailable as e:
            # What went out was this GET, not a request with a code or refresh token.
            e.request_sent = False
            raise
        if status == 429 or status >= 500:
            raise FetchUnavailable(url, status)
        if not (200 <= status < 300):
            raise HttpStatusError(url, status)
        if len(body) > MAX_ANSWER_BYTES:
            raise AnswerTooLarge
        return parse_json(body)

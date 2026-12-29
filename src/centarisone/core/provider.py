"""One issuer: its discovery document, read once, and its keys."""

from __future__ import annotations

from typing import Any

from .discovery import Discovery, parse_discovery
from .errors import AnswerTooLarge, FetchUnavailable, HttpStatusError, IssuerMismatchError, UnknownKidError
from .http import MAX_ANSWER_BYTES, HttpGet
from .jwks import CachedJwks, JwkSet
from .jwt import header_kid
from .single_flight import SingleFlight
from .text import parse_json

# A JWKS cache's bounded TTL. 5 minutes matches centarisone's own documented client-side cache.
JWKS_CACHE_TTL_SECS = 300


def same_issuer(a: str, b: str) -> bool:
    """Equal as strings, except for one `/` at the end."""
    return a.removesuffix("/") == b.removesuffix("/")


class Provider:
    """Makes no request until something is asked of it. Safe to share between threads."""

    def __init__(self, issuer_url: str, http_get: HttpGet) -> None:
        self.issuer_url = issuer_url.removesuffix("/")
        self.keys = CachedJwks(JWKS_CACHE_TTL_SECS, self._fetch_keys)
        self._http_get = http_get
        self._found: Discovery | None = None
        self._flight = SingleFlight[Discovery]()

    def discovery(self) -> Discovery:
        return self._found or self._flight.run(self._discover)[0]

    def keys_for(self, token: str) -> JwkSet:
        """The key that signed `token`, or an empty set when the issuer does not have it."""
        kid = header_kid(token)
        if kid is None:
            return JwkSet()
        try:
            return JwkSet(keys=[self.keys.find(kid)])
        except UnknownKidError:
            return JwkSet()

    def _discover(self) -> Discovery:
        if self._found is not None:
            return self._found
        found = parse_discovery(self._get_json(f"{self.issuer_url}/.well-known/openid-configuration"))
        # OIDC Discovery 1.0 section 4.3: a response from the wrong (or a compromised) server could
        # otherwise redirect trust elsewhere.
        if not same_issuer(found.issuer, self.issuer_url):
            raise IssuerMismatchError(configured=self.issuer_url, discovered=found.issuer)
        self._found = found
        return found

    def _fetch_keys(self) -> JwkSet:
        return JwkSet.from_dict(self._get_json(self.discovery().jwks_uri))

    def _get_json(self, url: str) -> Any:
        status, body = self._http_get(url)
        if status == 429 or status >= 500:
            raise FetchUnavailable(url, status)
        if not (200 <= status < 300):
            raise HttpStatusError(url, status)
        if len(body) > MAX_ANSWER_BYTES:
            raise AnswerTooLarge
        return parse_json(body)

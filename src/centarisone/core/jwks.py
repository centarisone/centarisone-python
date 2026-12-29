"""JWKS parsing and a bounded-TTL cache that refreshes once on an unknown `kid`. Contract:
`contract/auth/core/jwks-cache.md`."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .errors import JwksError, UnknownKidError
from .single_flight import SingleFlight

# Anyone can send a token with a made-up kid, so the list of missing ones must not grow for ever.
_MAX_CONFIRMED_MISSING = 1000


@dataclass(frozen=True)
class Jwk:
    """One RSA signing key as published in a JWK Set. Only the fields `centarisone` publishes
    for an RS256 key are kept; others are ignored."""

    kid: str
    kty: str
    n: str  # base64url (no padding) modulus
    e: str  # base64url (no padding) public exponent
    alg: str | None = None


@dataclass(frozen=True)
class JwkSet:
    keys: list[Jwk] = field(default_factory=list)

    @classmethod
    def from_dict(cls, document: dict[str, Any]) -> JwkSet:
        """Keys of a type other than RSA are left out."""
        raw_keys = document.get("keys") if isinstance(document, dict) else None
        if not isinstance(raw_keys, list):
            raise JwksError("failed to parse JWKS: no list of keys")
        keys = []
        for raw in raw_keys:
            if not isinstance(raw, dict) or not isinstance(raw.get("kty"), str):
                raise JwksError("failed to parse JWKS: a key has no kty")
            if raw["kty"] != "RSA":
                continue
            if not all(isinstance(raw.get(f), str) for f in ("kid", "n", "e")):
                raise JwksError("failed to parse JWKS: an RSA key has no kid, n or e")
            keys.append(Jwk(kid=raw["kid"], kty=raw["kty"], n=raw["n"], e=raw["e"], alg=raw.get("alg")))
        return cls(keys=keys)

    def find(self, kid: str) -> Jwk | None:
        return next((k for k in self.keys if k.kid == kid), None)


class CachedJwks:
    """A JWKS cache in front of a fetcher. `fetch` returns the current set from `jwks_uri`
    (typically an HTTP GET + `JwkSet.from_dict`); the cache decides *when* to call it. Safe to
    share between threads: one fetch runs at a time, and a lookup the cache can answer never
    waits for it."""

    def __init__(
        self,
        ttl_secs: float,
        fetch: Callable[[], JwkSet],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl_secs = ttl_secs
        self._fetch = fetch
        self._clock = clock
        self._lock = threading.Lock()
        self._flight = SingleFlight[JwkSet]()
        self._fetched_at: float | None = None
        self._set: JwkSet | None = None
        # kids already confirmed absent from `_set` by a lookup against *this* fetched
        # generation, oldest first, so a repeated lookup of the same persistently-unknown kid
        # within the TTL window is a cache hit (a confirmed miss), not another fetch.
        self._confirmed_missing: dict[str, None] = {}
        self.fetch_count = 0

    def find(self, kid: str) -> Jwk:
        """Looks up `kid`. Refreshes from `fetch` once when the cache is stale, empty, or this
        exact `kid` has never been checked against the currently cached set. A `kid` already
        confirmed absent from a still-fresh set is a cache hit, not another fetch
        (`jwks-cache.md`: "the cache does not retry in a loop")."""
        while True:
            with self._lock:
                fresh = self._fresh_set()
                jwk = fresh.find(kid) if fresh is not None else None
                missing = fresh is not None and kid in self._confirmed_missing
            if jwk is None and not missing:
                found, led = self._flight.run(lambda: self._refresh(kid))
                if not led:
                    # That fetch was for somebody else and may have begun before this lookup.
                    continue
                jwk = found.find(kid)
            if jwk is None:
                raise UnknownKidError(kid)
            return jwk

    def warm(self) -> None:
        """Fetches the set when there is no fresh one."""
        with self._lock:
            fresh = self._fresh_set() is not None
        if not fresh:
            self._flight.run(lambda: self._refresh(None))

    def _fresh_set(self) -> JwkSet | None:
        """The cached set while its TTL lasts. The caller holds the lock."""
        if self._fetched_at is None or self._clock() >= self._fetched_at + self._ttl_secs:
            return None
        return self._set

    def _refresh(self, kid: str | None) -> JwkSet:
        with self._lock:
            fresh = self._fresh_set()
            # A fetch that ended between the caller's look and this one may have answered already.
            if fresh is not None and (kid is None or fresh.find(kid) or kid in self._confirmed_missing):
                return fresh
            now = self._clock()

        new_set = self._fetch()

        with self._lock:
            self.fetch_count += 1
            self._set = new_set
            self._fetched_at = now
            # Kept across fetches, so cycling between several distinct unknown kids doesn't force
            # a fresh refetch for one just because another one was looked up in between.
            missing = {k: None for k in self._confirmed_missing if new_set.find(k) is None}
            if kid is not None and new_set.find(kid) is None:
                missing[kid] = None
            for oldest in list(missing)[:-_MAX_CONFIRMED_MISSING]:
                del missing[oldest]
            self._confirmed_missing = missing
        return new_set

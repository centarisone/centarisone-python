"""JWKS parsing and a bounded-TTL cache that refreshes once on an unknown `kid`. Contract:
`contract/auth/core/jwks-cache.md`."""

from __future__ import annotations

import base64
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa

from .errors import JwksError, Unavailable, UnknownKidError, fresh_copy
from .single_flight import SingleFlight

# Anyone can send a token with a made-up kid, so what one can cause or fill has a limit.
_MAX_CONFIRMED_MISSING = 1000
_MAX_KID_BYTES = 256
_MIN_KEY_BITS = 2048
_UNKNOWN_KID_PAUSE_SECS = 10
_FAILURE_SHARED_SECS = 1
# Only for those who wait: the caller that fetches has the time limit of its transport, since a
# shorter one would take a background thread.
_WAIT_WHILE_FRESH_SECS = 2


def _b64url_to_int(value: str) -> int:
    padded = value + "=" * (-len(value) % 4)
    return int.from_bytes(base64.urlsafe_b64decode(padded), "big")


@dataclass(frozen=True)
class Jwk:
    """One RSA signing key as published in a JWK Set. Only the fields `centarisone` publishes
    for an RS256 key are kept; others are ignored."""

    kid: str
    kty: str
    n: str  # base64url (no padding) modulus
    e: str  # base64url (no padding) public exponent
    alg: str | None = None

    def public_key(self) -> rsa.RSAPublicKey:
        """Raises `ValueError` when the numbers are no RSA key."""
        return rsa.RSAPublicNumbers(_b64url_to_int(self.e), _b64url_to_int(self.n)).public_key()


@dataclass(frozen=True)
class JwkSet:
    keys: list[Jwk] = field(default_factory=list)

    @classmethod
    def from_dict(cls, document: dict[str, Any]) -> JwkSet:
        """Only the usable keys: RSA of 2048 bits or more, for RS256 signatures, with a `kid`."""
        raw_keys = document.get("keys") if isinstance(document, dict) else None
        if not isinstance(raw_keys, list):
            raise JwksError("failed to parse JWKS: no list of keys")
        return cls(keys=[key for key in map(_usable_key, raw_keys) if key is not None])

    def find(self, kid: str) -> Jwk | None:
        return next((k for k in self.keys if k.kid == kid), None)


def _usable_key(raw: object) -> Jwk | None:
    if not isinstance(raw, dict) or raw.get("kty") != "RSA":
        return None
    if raw.get("alg", "RS256") != "RS256" or raw.get("use", "sig") != "sig":
        return None
    if not all(isinstance(raw.get(f), str) and raw[f] for f in ("kid", "n", "e")):
        return None
    key = Jwk(kid=raw["kid"], kty=raw["kty"], n=raw["n"], e=raw["e"], alg=raw.get("alg"))
    try:
        return key if key.public_key().key_size >= _MIN_KEY_BITS else None
    except ValueError:
        return None


def _is_possible(kid: str) -> bool:
    return 0 < len(kid.encode("utf-8", "surrogatepass")) <= _MAX_KID_BYTES


class CachedJwks:
    """A JWKS cache in front of a fetcher. `fetch` returns the current set from `jwks_uri`
    (typically an HTTP GET + `JwkSet.from_dict`); the cache decides *when* to call it. Safe to
    share between threads: one fetch runs at a time, and a lookup the cache can answer never
    waits for it. Contract: `jwks-cache.md`."""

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
        self._flight = SingleFlight[tuple[JwkSet, bool]]()
        self._fetched_at: float | None = None
        self._set = JwkSet()
        # kids already confirmed absent from `_set`, oldest first, so a repeated lookup of the same
        # one within the TTL window is a cache hit (a confirmed miss), not another fetch.
        self._confirmed_missing: dict[str, None] = {}
        self._unknown_kid_ended_at: float | None = None
        self._failure: tuple[float, Exception] | None = None
        self._fetching = False
        self.fetch_count = 0

    def find(self, kid: str) -> Jwk:
        """Looks up `kid`. Fetches when the cache is stale or empty, or when `kid` is not in the
        cached set and no fetch for an unknown `kid` ended in the last 10 seconds. While a fetch
        runs, waits for its answer instead, but with a fresh set not for one that has run for 2
        seconds. Raises `UnknownKidError`, or what `fetch` raised."""
        if not _is_possible(kid):
            raise UnknownKidError(None)
        while True:
            with self._lock:
                answer, seen = self._answer(kid), self.fetch_count
                limit_secs = _WAIT_WHILE_FRESH_SECS if self._is_fresh() else None
            if answer is None:
                (found, fetched), led = self._flight.run(partial(self._refresh, kid, seen), limit_secs)
                if not led and not fetched:
                    continue
                answer = found.find(kid) or UnknownKidError(kid)
            if isinstance(answer, Exception):
                raise answer
            return answer

    def find_issued(self, kid: str) -> Jwk:
        """For a token that just came from the token endpoint. Its code or refresh token is used up
        and nobody else can put a made-up `kid` there, so this waits for as long as a fetch takes,
        and asks again without a pause. Never for a token that somebody sends to an API."""
        if not _is_possible(kid):
            raise UnknownKidError(None)
        # The first fetch can be one that began before the token was signed; the second cannot.
        for _ in range(2):
            with self._lock:
                jwk = self._set.find(kid) if self._is_fresh() else None
                failure = self._recent_failure()
            if jwk is not None:
                return jwk
            if failure is not None:
                raise failure
            (found, _), led = self._flight.run(partial(self._refresh, None, None))
            jwk = found.find(kid)
            if jwk is not None:
                return jwk
            if led:
                break
        raise UnknownKidError(kid)

    def warm(self) -> None:
        """Fetches the set when there is no fresh one."""
        with self._lock:
            if self._is_fresh():
                return
            failure, seen = self._recent_failure(), self.fetch_count
        if failure is not None:
            raise failure
        self._flight.run(partial(self._refresh, None, seen))

    def _is_fresh(self) -> bool:
        return self._fetched_at is not None and self._clock() < self._fetched_at + self._ttl_secs

    def _recent_failure(self) -> Exception | None:
        if self._failure is None or self._clock() >= self._failure[0] + _FAILURE_SHARED_SECS:
            return None
        return fresh_copy(self._failure[1])

    def _answer(self, kid: str) -> Jwk | Exception | None:
        """What the cache can say without a fetch, or `None`. The caller holds the lock."""
        fresh = self._is_fresh()
        if fresh:
            jwk = self._set.find(kid)
            if jwk is not None:
                return jwk
            if kid in self._confirmed_missing:
                return UnknownKidError(kid)
        failure = self._recent_failure()
        if failure is not None:
            return failure
        if self._fetching:
            return None
        ended = self._unknown_kid_ended_at
        if fresh and ended is not None and self._clock() < ended + _UNKNOWN_KID_PAUSE_SECS:
            # After a failed fetch nobody knows whether the issuer has this key.
            return UnknownKidError(kid) if self._failure is None else fresh_copy(self._failure[1])
        return None

    def _ended(self, for_unknown_kid: bool) -> None:
        self._fetching = False
        if for_unknown_kid:
            self._unknown_kid_ended_at = self._clock()

    def _refresh(self, kid: str | None, seen: int | None) -> tuple[JwkSet, bool]:
        """The set, and whether it was fetched now. `seen` is `fetch_count` when the caller looked,
        or `None` to fetch in any case."""
        with self._lock:
            # A fetch that ended between the caller's look and this one has the answer.
            if seen is not None and self.fetch_count != seen:
                return self._set, False
            answer = self._recent_failure() if kid is None else self._answer(kid)
            if isinstance(answer, Jwk | UnknownKidError):
                return self._set, False
            if answer is not None:
                raise answer
            now = self._clock()
            for_unknown_kid = self._is_fresh()
            self._fetching = True

        try:
            new_set = self._fetch()
            if not new_set.keys:
                raise Unavailable("the key set has no usable key", request_sent=False)
        except BaseException as e:
            with self._lock:
                self._ended(for_unknown_kid)
                if isinstance(e, Exception):
                    self._failure = (self._clock(), fresh_copy(e))
            raise

        with self._lock:
            # In one step with the new set, or a lookup in between would miss a key that just came.
            self._ended(for_unknown_kid)
            self.fetch_count += 1
            self._set = new_set
            self._fetched_at = now
            self._failure = None
            missing = {k: None for k in self._confirmed_missing if new_set.find(k) is None}
            if kid is not None and new_set.find(kid) is None:
                missing[kid] = None
            for oldest in list(missing)[:-_MAX_CONFIRMED_MISSING]:
                del missing[oldest]
            self._confirmed_missing = missing
        return new_set, True

import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fake_issuer import CLIENT_ID, PERSON

from centarisone.core import CachedJwks, Jwk, JwkSet, Unavailable, UnknownKidError
from centarisone.verify import Verifier

WAIT = 5


def set_of(*kids):
    return JwkSet(keys=[Jwk(kid=k, kty="RSA", n="n", e="AQAB") for k in kids])


class SlowFetch:
    def __init__(self, *results):
        self.results = list(results)
        self.started, self.go_on = threading.Event(), threading.Event()
        self.running = self.most = self.calls = 0
        self.lock = threading.Lock()

    def __call__(self):
        with self.lock:
            self.running += 1
            self.calls += 1
            self.most = max(self.most, self.running)
            result = self.results[min(self.calls, len(self.results)) - 1]
        self.started.set()
        assert self.go_on.wait(WAIT)
        with self.lock:
            self.running -= 1
        if isinstance(result, Exception):
            raise result
        return result


def run_together(fetch, work, count):
    with ThreadPoolExecutor(count) as pool:
        jobs = [pool.submit(work) for _ in range(count)]
        assert fetch.started.wait(WAIT)
        time.sleep(0.1)
        fetch.go_on.set()
        return [job.exception(WAIT) or job.result() for job in jobs]


def test_a_cold_cache_is_filled_once():
    fetch = SlowFetch(set_of("a"))
    cache = CachedJwks(300, fetch)
    found = run_together(fetch, lambda: cache.find("a"), 20)
    assert {k.kid for k in found} == {"a"}
    assert fetch.calls == cache.fetch_count == 1


def test_one_fetch_at_a_time_for_an_unknown_kid():
    fetch = SlowFetch(set_of("a"))
    cache = CachedJwks(300, fetch)
    found = run_together(fetch, lambda: cache.find("zz"), 20)
    assert all(isinstance(e, UnknownKidError) for e in found)
    assert fetch.most == 1
    assert fetch.calls <= 2


def test_a_known_key_does_not_wait_for_a_slow_fetch():
    fetch = SlowFetch(set_of("a"))
    cache = CachedJwks(300, fetch)
    fetch.go_on.set()
    cache.find("a")
    fetch.go_on.clear()
    fetch.started.clear()
    with ThreadPoolExecutor(2) as pool:
        slow = pool.submit(cache.find, "zz")
        assert fetch.started.wait(WAIT)
        assert pool.submit(cache.find, "a").result(1).kid == "a"
        assert not slow.done()
        fetch.go_on.set()
        assert isinstance(slow.exception(WAIT), UnknownKidError)


def test_a_failed_fetch_reaches_all_who_waited_and_the_next_lookup_tries_again():
    fetch = SlowFetch(Unavailable("x"), set_of("a"))
    cache = CachedJwks(300, fetch)
    found = run_together(fetch, lambda: cache.find("a"), 10)
    assert all(isinstance(e, Unavailable) for e in found)
    assert fetch.calls == 1
    assert cache.find("a").kid == "a"


def test_an_interrupted_fetch_does_not_block_the_next():
    results = [KeyboardInterrupt(), set_of("a")]

    def fetch():
        result = results.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result

    cache = CachedJwks(300, fetch)
    with pytest.raises(KeyboardInterrupt):
        cache.find("a")
    assert cache.find("a").kid == "a"


def test_the_list_of_unknown_kids_is_bounded():
    cache = CachedJwks(300, lambda: set_of("a"))
    for i in range(1100):
        with pytest.raises(UnknownKidError):
            cache.find(f"unknown-{i}")
    assert len(cache._confirmed_missing) == 1000


def test_one_verifier_for_many_threads(issuer):
    verifier = Verifier(issuer.url, "1234567890123456")
    token = issuer.access_token(CLIENT_ID, PERSON)
    with ThreadPoolExecutor(16) as pool:
        subjects = set(pool.map(lambda _: verifier.verify_access_token(token).sub, range(64)))
    assert subjects == {PERSON}
    assert len(issuer.sent_to("/oauth/v2/keys")) == 1

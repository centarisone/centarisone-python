import itertools
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import pytest
from fake_issuer import CLIENT_ID, PERSON, PROJECT, Answer, jwk, private_key

from centarisone.core import CachedJwks, HttpTransport, Jwk, JwkSet, Unavailable, UnknownKidError
from centarisone.core.provider import Provider
from centarisone.verify import Verifier

WAIT = 5


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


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
    assert fetch.calls == 1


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
        assert pool.submit(cache.find, "a").result(WAIT).kid == "a"
        assert not slow.done()
        fetch.go_on.set()
        assert isinstance(slow.exception(WAIT), UnknownKidError)


def test_a_failed_fetch_reaches_all_who_waited_and_the_next_lookup_tries_again():
    fetch = SlowFetch(Unavailable("x"), set_of("a"))
    clock = Clock()
    cache = CachedJwks(300, fetch, clock)
    found = run_together(fetch, lambda: cache.find("a"), 10)
    assert all(type(e) is Unavailable and str(e) == str(Unavailable("x")) for e in found)
    assert len({id(e) for e in found}) == 10
    assert len({id(e.__traceback__) for e in found}) == 10
    assert sum(e.__context__ is e.__cause__ is None for e in found) == 10
    assert fetch.calls == 1

    clock.now += 0.9
    with pytest.raises(Unavailable) as one:
        cache.find("a")
    with pytest.raises(Unavailable) as two:
        cache.warm()
    assert one.value is not two.value
    assert fetch.calls == 1
    clock.now += 0.2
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
    clock = Clock()
    cache = CachedJwks(10**6, lambda: set_of("a"), clock)
    for i in range(1100):
        clock.now += 10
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


def test_a_waiter_does_not_see_the_locals_of_the_one_who_fetched():
    class Foreign(Exception):
        def __init__(self, one, two):
            super().__init__(f"{one} {two}")

    fetch = SlowFetch(Foreign("a", "b"))
    cache = CachedJwks(300, fetch)

    def work(name):
        marker = f"local-of-{name}"
        try:
            cache.find("a")
        except Exception as e:
            frames = []
            trace = e.__traceback__
            while trace is not None:
                frames.append(trace.tb_frame.f_locals.get("marker"))
                trace = trace.tb_next
            return type(e), [f for f in frames if f and f != marker]

    names = iter(range(10))
    results = run_together(fetch, lambda: work(next(names)), 10)
    assert all(foreign == [] for _, foreign in results)
    assert {kind for kind, _ in results} == {Foreign}


def rotating():
    """A cache that holds "a", and whose next fetch is slow and brings "b" as well."""
    clock = Clock()
    fetch = SlowFetch(set_of("a"))
    cache = CachedJwks(300, fetch, clock)
    fetch.go_on.set()
    cache.find("a")
    fetch.go_on.clear()
    fetch.started.clear()
    return clock, fetch, cache


@pytest.mark.parametrize("first", ["b", "made-up"])
def test_lookups_during_a_fetch_take_its_answer(first):
    clock, fetch, cache = rotating()
    fetch.results = [set_of("a", "b")]
    with ThreadPoolExecutor(12) as pool:
        leader = pool.submit(cache.find, first)
        assert fetch.started.wait(WAIT)
        good = [pool.submit(cache.find, "b") for _ in range(10)]
        made_up = pool.submit(cache.find, "zz")
        time.sleep(0.1)
        assert not any(job.done() for job in [*good, made_up])
        fetch.go_on.set()
        assert {job.result(WAIT).kid for job in good} == {"b"}
        assert isinstance(made_up.exception(WAIT), UnknownKidError)
        assert (leader.exception(WAIT) is None) == (first == "b")
    assert fetch.calls == 2

    # Between fetches the pause holds: at once, without a fetch, and not remembered.
    with pytest.raises(UnknownKidError):
        cache.find("yy")
    assert fetch.calls == 2
    assert "yy" not in cache._confirmed_missing
    clock.now += 10
    with pytest.raises(UnknownKidError):
        cache.find("yy")
    assert fetch.calls == 3


def test_a_hanging_key_endpoint_holds_no_one_for_long(monkeypatch):
    monkeypatch.setattr("centarisone.core.jwks._WAIT_WHILE_FRESH_SECS", 0.3)
    clock, fetch, cache = rotating()
    fetch.results = [Unavailable("TimeoutError")]
    with ThreadPoolExecutor(8) as pool:
        leader = pool.submit(cache.find, "made-up-0")
        assert fetch.started.wait(WAIT)
        waiters = [pool.submit(cache.find, f"made-up-{i}") for i in range(1, 8)]
        assert cache.find("a").kid == "a"
        # Every other worker is taken, so this one runs when the first waiter has given up.
        assert pool.submit(cache.find, "a").result(3).kid == "a"
        errors = [job.exception(WAIT) for job in waiters]
        assert {type(e) for e in errors} == {Unavailable}
        assert not any(e.request_sent for e in errors)
        assert not leader.done()
        clock.now += 60
        fetch.go_on.set()
        assert isinstance(leader.exception(WAIT), Unavailable)
    assert fetch.calls == 2

    clock.now += 9.9
    with pytest.raises(Unavailable):
        cache.find("made-up-8")
    assert fetch.calls == 2
    clock.now += 0.2
    with pytest.raises(Unavailable):
        cache.find("made-up-8")
    assert fetch.calls == 3


def test_a_queue_of_made_up_kids_does_not_wait_one_after_the_other(monkeypatch):
    monkeypatch.setattr("centarisone.core.jwks._WAIT_WHILE_FRESH_SECS", 0.4)
    _, fetch, cache = rotating()
    with ThreadPoolExecutor(8) as pool:
        started = time.monotonic()
        made_up = [pool.submit(cache.find, f"made-up-{i}") for i in range(100)]
        assert pool.submit(cache.find, "a").result(WAIT).kid == "a"
        # One after the other they would take 14 rounds, and the fetch gives up after `WAIT`.
        assert time.monotonic() - started < 3
        done = list(itertools.islice(as_completed(made_up, WAIT), 99))
        assert {type(job.exception()) for job in done} == {Unavailable}
        assert sum(not job.done() for job in made_up) == 1
        fetch.go_on.set()
    assert fetch.calls == 2


@pytest.mark.parametrize("has_key", [True, False])
def test_an_issued_token_is_looked_up_in_a_fetch_that_began_after_it(has_key):
    """The running fetch began before the rotation, so its answer does not settle anything."""
    _, fetch, cache = rotating()
    fetch.results = [set_of("a"), set_of("a"), set_of("a", "b") if has_key else set_of("a")]
    with ThreadPoolExecutor(4) as pool:
        made_up = pool.submit(cache.find, "made-up")
        assert fetch.started.wait(WAIT)
        issued = [pool.submit(cache.find_issued, "b") for _ in range(3)]
        time.sleep(0.1)
        fetch.go_on.set()
        assert isinstance(made_up.exception(WAIT), UnknownKidError)
        errors = [job.exception(WAIT) for job in issued]
    assert [e is None for e in errors] == [has_key] * 3
    assert fetch.calls >= 3
    assert fetch.most == 1


def test_without_a_fresh_set_a_lookup_waits_for_the_whole_fetch(monkeypatch):
    monkeypatch.setattr("centarisone.core.jwks._WAIT_WHILE_FRESH_SECS", 0.01)
    fetch = SlowFetch(set_of("a"))
    cache = CachedJwks(300, fetch)
    assert {k.kid for k in run_together(fetch, lambda: cache.find("a"), 5)} == {"a"}


def test_a_lookup_that_comes_to_the_fetch_just_after_its_end_starts_no_other():
    fetch = SlowFetch(set_of("a"))
    fetch.go_on.set()
    cache = CachedJwks(300, fetch)
    run = cache._flight.run

    def late(fn, wait_secs):
        cache._flight.run = run
        cache.find("a")
        return run(fn, wait_secs)

    cache._flight.run = late
    with pytest.raises(UnknownKidError):
        cache.find("zz")
    assert fetch.calls == 1


def test_a_long_or_empty_kid_never_causes_a_fetch():
    fetch = SlowFetch(set_of("a"))
    cache = CachedJwks(300, fetch)
    for kid in ("", "k" * 257, "\u00e9" * 129, "\udc80" * 100):
        for find in (cache.find, cache.find_issued):
            with pytest.raises(UnknownKidError):
                find(kid)
    assert fetch.calls == 0


def test_a_set_without_a_key_is_a_failed_fetch_and_keeps_the_old_one():
    clock, sets = Clock(), [set_of("a"), set_of(), set_of("a", "b")]
    cache = CachedJwks(300, lambda: sets.pop(0), clock)
    cache.find("a")
    with pytest.raises(Unavailable) as refused:
        cache.find("b")
    assert not refused.value.request_sent
    assert cache.find("a").kid == "a"
    clock.now += 2
    with pytest.raises(Unavailable):
        cache.find("b")
    clock.now += 10
    assert cache.find("b").kid == "b"


def test_a_missing_kid_that_a_new_set_has_is_found():
    clock, sets = Clock(), [set_of("a"), set_of("a"), set_of("a", "b")]
    cache = CachedJwks(300, lambda: sets.pop(0), clock)
    cache.find("a")
    with pytest.raises(UnknownKidError):
        cache.find("b")
    clock.now += 301
    assert cache.find("b").kid == "b"
    assert not cache._confirmed_missing


class Issuer:
    def __init__(self):
        self.calls, self.status = 0, 200

    def __call__(self, url):
        self.calls += 1
        base = "https://auth.example.com"
        names = ("authorization_endpoint", "token_endpoint", "jwks_uri")
        return self.status, json.dumps({"issuer": base} | {n: f"{base}/{self.calls}" for n in names})


def test_discovery_is_read_again_every_hour_and_the_old_one_is_kept_when_that_fails():
    clock, issuer = Clock(), Issuer()
    provider = Provider("https://auth.example.com", issuer, clock)
    assert issuer.calls == 0
    first = provider.discovery()
    clock.now += 3599
    assert provider.discovery() is first
    clock.now += 1
    issuer.status = 503
    assert provider.discovery() is provider.discovery() is first
    assert issuer.calls == 2
    clock.now += 60
    issuer.status = 200
    assert provider.discovery().token_endpoint.endswith("/3")
    assert provider.discovery().token_endpoint.endswith("/3")
    assert issuer.calls == 3


def test_a_first_discovery_that_fails_is_tried_again():
    issuer = Issuer()
    provider = Provider("https://auth.example.com", issuer)
    issuer.status = 503
    with pytest.raises(Unavailable) as refused:
        provider.discovery()
    assert not refused.value.request_sent
    issuer.status = 200
    provider.discovery()


def test_a_token_check_with_fresh_keys_does_not_touch_discovery(issuer):
    clock, hang, reading = Clock(), threading.Event(), threading.Event()
    transport = HttpTransport()
    hanging = False

    def get(url):
        if hanging and url.endswith("/openid-configuration"):
            reading.set()
            assert hang.wait(WAIT)
        return transport.get(url)

    verifier = Verifier(issuer.url, PROJECT, get)
    provider = verifier._provider = Provider(issuer.url, get, clock)
    token = issuer.access_token(CLIENT_ID, PERSON)
    verifier.verify_access_token(token)
    clock.now += 3500
    verifier.verify_access_token(token)  # reads the keys again
    clock.now += 200
    hanging = True
    old = provider._found
    with ThreadPoolExecutor(3) as pool:
        try:
            assert pool.submit(verifier.verify_access_token, token).result(3).sub == PERSON
            assert not reading.is_set()
            slow = pool.submit(provider.discovery)
            assert reading.wait(WAIT)
            assert pool.submit(provider.discovery).result(3) is old
            assert pool.submit(verifier.verify_access_token, token).result(3).sub == PERSON
            assert not slow.done()
        finally:
            hang.set()
        assert slow.result(WAIT) is not old


def test_a_failed_fetch_never_makes_a_good_token_a_refused_one(issuer):
    clock = Clock()
    verifier = Verifier(issuer.url, PROJECT)
    verifier._provider = Provider(issuer.url, HttpTransport().get, clock)
    verifier.verify_access_token(issuer.access_token(CLIENT_ID, PERSON))
    issuer.published.append(jwk(private_key(), "key-2"))
    issuer.kid = "key-2"
    issuer.answers["/oauth/v2/keys"] = Answer(500)
    token, start = issuer.access_token(CLIENT_ID, PERSON), clock.now
    for at, fetches in [(0, 2), (5, 2), (11, 3)]:
        clock.now = start + at
        with pytest.raises(Unavailable):
            verifier.verify_access_token(token)
        assert len(issuer.sent_to("/oauth/v2/keys")) == fetches

    del issuer.answers["/oauth/v2/keys"]
    clock.now = start + 22
    assert verifier.verify_access_token(token).sub == PERSON

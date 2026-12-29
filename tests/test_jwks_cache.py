"""contract/auth/core/jwks-cache.md"""

import pytest
from vectors import load, vector_params

from centarisone.core import CachedJwks, Jwk, JwkSet, UnknownKidError

FIXTURE = "core/testcases/jwks-cache.json"


def cases():
    return load(FIXTURE)


def test_fixture_is_not_empty():
    assert len(cases()) > 0


def _set_of(kids: list[str]) -> JwkSet:
    return JwkSet(keys=[Jwk(kid=kid, kty="RSA", alg="RS256", n="n", e="AQAB") for kid in kids])


@pytest.mark.parametrize("case", vector_params(FIXTURE))
def test_matches_spec_fixture(case):
    fetches = case["fetches"]
    call_idx = {"i": 0}

    def fetch() -> JwkSet:
        i = call_idx["i"]
        call_idx["i"] += 1
        return _set_of(fetches[i])

    now = {"t": 0.0}
    cache = CachedJwks(case["ttl_secs"], fetch, clock=lambda: now["t"])

    for step in case["steps"]:
        now["t"] = step["at_secs"]
        try:
            cache.find(step["lookup_kid"])
            found = True
        except UnknownKidError:
            found = False
        assert found == step["expect_found"], f"case {case['name']!r} step at {step['at_secs']}"
        assert cache.fetch_count == step["expect_fetch_count"], (
            f"case {case['name']!r} step at {step['at_secs']}"
        )

"""contract/auth/core/jwt-verify.md"""

import pytest
from vectors import load, vector_params

from centarisone.core import JwkSet, verify_signature

FIXTURE = "core/testcases/jwt-verify.json"


def fixture():
    return load(FIXTURE)


def test_fixture_is_not_empty():
    assert len(fixture()["cases"]) > 0


@pytest.mark.parametrize("case", vector_params(FIXTURE))
def test_matches_spec_fixture(case):
    jwks = JwkSet.from_dict(fixture()["jwks"])
    outcome = verify_signature(case["token"], jwks)

    if case["outcome"] == "ok":
        assert outcome.outcome == "ok", f"case {case['name']!r} expected ok, got {outcome.outcome}"
        assert outcome.claims == case["claims"], f"case {case['name']!r} claims mismatch"
    else:
        assert outcome.outcome == case["outcome"], f"case {case['name']!r}"

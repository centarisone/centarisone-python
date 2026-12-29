"""contract/auth/verify/authz-check.md"""

import pytest
from vectors import load, vector_params

from centarisone.verify import CheckError, Forbidden, Reason, Unauthorized, Unexpected
from centarisone.verify.authz import decode_response

FIXTURE = "verify/testcases/authz-check.json"

_REASON_EXCEPTIONS: dict[str, type[CheckError]] = {
    "unauthorized": Unauthorized,
    "forbidden": Forbidden,
    "unexpected": Unexpected,
}


def cases():
    return load(FIXTURE)


def test_fixture_is_not_empty():
    assert len(cases()) > 0


@pytest.mark.parametrize("case", vector_params(FIXTURE))
def test_matches_spec_fixture(case):
    if case["outcome"] == "decision":
        decision = decode_response(case["status"], case["body"])
        assert decision.allowed == case["allowed"], f"case {case['name']!r}"
        assert decision.reason == Reason(case["reason"]), f"case {case['name']!r}"
        assert decision.by == case.get("by"), f"case {case['name']!r}"
    else:
        with pytest.raises(_REASON_EXCEPTIONS[case["reason"]]):
            decode_response(case["status"], case["body"])

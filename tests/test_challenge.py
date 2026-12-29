"""contract/auth/pkce/pkce-challenge.md"""

import re

import pytest
from vectors import load, vector_params

from centarisone.pkce import code_challenge_s256, generate_code_verifier

FIXTURE = "pkce/testcases/pkce-challenge.json"

_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]+$")


def cases():
    return load(FIXTURE)


def test_fixture_is_not_empty():
    assert len(cases()) > 0


@pytest.mark.parametrize("case", vector_params(FIXTURE))
def test_matches_spec_fixture(case):
    assert code_challenge_s256(case["code_verifier"]) == case["code_challenge"], f"case {case['name']!r}"


@pytest.mark.parametrize("length", [43, 60, 128])
def test_generated_verifier_is_in_range_and_alphabet(length):
    verifier = generate_code_verifier(length)
    assert len(verifier) == length
    assert _VERIFIER_RE.match(verifier)


def test_generated_verifiers_are_not_reused():
    a = generate_code_verifier(43)
    b = generate_code_verifier(43)
    assert a != b, "two generated verifiers collided, CSPRNG looks broken"


@pytest.mark.parametrize("length", [10, 42, 129, 200])
def test_rejects_out_of_range_length(length):
    with pytest.raises(ValueError, match="43"):
        generate_code_verifier(length)

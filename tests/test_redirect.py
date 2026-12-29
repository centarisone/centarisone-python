"""contract/auth/pkce/redirect-uri.md"""

import pytest
from vectors import load, vector_params

from centarisone.pkce import allows_redirect, is_literal_localhost, is_loopback_http_uri

FIXTURE = "pkce/testcases/redirect-uri.json"


def cases():
    return load(FIXTURE)


def test_fixture_is_not_empty():
    assert len(cases()) > 0


@pytest.mark.parametrize("case", vector_params(FIXTURE))
def test_matches_spec_fixture(case):
    assert allows_redirect(case["registered"], case["requested"]) == case["allowed"], f"case {case['name']!r}"


def test_literal_localhost_is_detected():
    assert is_literal_localhost("http://localhost:0/callback")
    assert not is_literal_localhost("http://127.0.0.1:0/callback")
    assert not is_literal_localhost("http://[::1]:0/callback")


def test_is_loopback_http_uri():
    assert is_loopback_http_uri("http://127.0.0.1:54321/callback")
    assert is_loopback_http_uri("http://[::1]/callback")
    assert not is_loopback_http_uri("http://localhost:0/callback")
    assert not is_loopback_http_uri("https://127.0.0.1:0/callback")
    assert not is_loopback_http_uri("https://attacker.example.com/callback")

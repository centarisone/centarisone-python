"""contract/auth/core/discovery.md"""

import pytest
from vectors import load, vector_params

from centarisone.core import CoreError, parse_discovery

FIXTURE = "core/testcases/discovery.json"


def cases():
    return load(FIXTURE)


def test_fixture_is_not_empty():
    assert len(cases()) > 0


@pytest.mark.parametrize("case", vector_params(FIXTURE))
def test_matches_spec_fixture(case):
    document = case["document"]
    if case.get("error"):
        with pytest.raises(CoreError):
            parse_discovery(document)
        return

    discovery = parse_discovery(document)
    assert discovery.issuer == case["issuer"]
    assert discovery.authorization_endpoint == case["authorization_endpoint"]
    assert discovery.token_endpoint == case["token_endpoint"]
    assert discovery.jwks_uri == case["jwks_uri"]
    assert discovery.revocation_endpoint == case.get("revocation_endpoint")
    assert discovery.end_session_endpoint == case.get("end_session_endpoint")

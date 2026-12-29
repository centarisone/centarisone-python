"""contract/auth/verify/id-token.md"""

import dataclasses

import pytest
from vectors import load, vector_params

from centarisone.core import JwkSet
from centarisone.verify import IdTokenInvalid, verify_id_token

FIXTURE = "verify/testcases/id-token.json"


@pytest.mark.parametrize("case", vector_params(FIXTURE))
def test_matches_spec_fixture(case):
    fx = load(FIXTURE)

    def check():
        jwks = JwkSet.from_dict(fx["jwks"])
        return verify_id_token(
            case["token"], jwks, fx["configured_issuer"], fx["client_id"], fx["nonce"], fx["now"]
        )

    if case["outcome"] == "ok":
        claims = check()
        given = {k: v for k, v in dataclasses.asdict(claims).items() if v not in (None, [])}
        assert given == case["claims"]
        assert fx["nonce"] not in repr(claims)
    else:
        assert case["outcome"] == "rejected"
        with pytest.raises(IdTokenInvalid) as refused:
            check()
        assert refused.value.reason == case["reason"]

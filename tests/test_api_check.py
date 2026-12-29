"""The access token check and the permission check over HTTP."""

import json

import pytest
from fake_issuer import CLIENT_ID, PERSON, Answer

from centarisone.core import DiscoveryError, HttpTransport, JwksError, JwkSet, Unavailable, verify_signature
from centarisone.verify import Forbidden, Resource, Unauthorized, Unexpected, Verifier, VerifyError
from centarisone.verify import check_permission as check

CHECK = "/api/v1/authz/check"
RESOURCE = Resource("stock", "1", {"outlet": "a"})


def test_verifier_with_the_default_transport(issuer):
    verifier = Verifier(issuer.url, "1234567890123456")
    assert verifier.verify_access_token(issuer.access_token(CLIENT_ID, PERSON)).sub == PERSON
    with pytest.raises(VerifyError) as refused:
        verifier.verify_access_token(issuer.id_token(CLIENT_ID, "n"))
    assert refused.value.reason == "wrong_typ"


@pytest.mark.parametrize("token", ["", "a.b.c", "\udc80", "\u00e9.\u00e9.\u00e9", "[" * 9000, None, 5])
def test_verifier_with_a_hostile_token(issuer, token):
    with pytest.raises(VerifyError) as refused:
        Verifier(issuer.url, "1234567890123456").verify_access_token(token)
    assert refused.value.reason == "signature"


def test_a_deeply_nested_header_is_malformed():
    from fake_issuer import b64url

    token = f"{b64url(b'[' * 200_000)}.e30.AA"
    assert verify_signature(token, JwkSet()).outcome == "malformed"


def test_verifier_lets_the_error_of_an_own_transport_through():
    class Mine(Exception):
        pass

    def get(url):
        raise Mine

    with pytest.raises(Mine):
        Verifier("https://auth.example.com", "1", get)


def test_documents_that_are_not_json(issuer):
    issuer.answers["/.well-known/openid-configuration"] = Answer(200, "<html>")
    with pytest.raises(DiscoveryError):
        Verifier(issuer.url, "1")
    issuer.answers = {"/oauth/v2/keys": Answer(200, "<html>")}
    with pytest.raises(JwksError):
        Verifier(issuer.url, "1").verify_access_token(issuer.access_token(CLIENT_ID, PERSON))


def test_a_key_of_another_type_does_not_break_the_set():
    keys = [{"kty": "EC", "kid": "ec"}, {"kty": "RSA", "kid": "a", "n": "AQAB", "e": "AQAB"}]
    assert [k.kid for k in JwkSet.from_dict({"keys": keys}).keys] == ["a"]


@pytest.mark.parametrize("document", [None, [], {}, {"keys": {}}, {"keys": [1]}, {"keys": [{"kty": "RSA"}]}])
def test_a_broken_key_set(document):
    with pytest.raises(JwksError):
        JwkSet.from_dict(document)


def test_permission_check(issuer):
    issuer.answers[CHECK] = Answer(200, json.dumps({"data": {"allowed": True, "reason": "role", "by": "m"}}))
    decision = check(
        HttpTransport().post_json_bearer, issuer.url + "/", "a.b.c", "stock.read", RESOURCE, {"x": 1}
    )
    assert decision.allowed
    [sent] = issuer.sent_to(CHECK)
    assert sent.headers["Authorization"] == "Bearer a.b.c"
    assert json.loads(sent.body) == {
        "permission": "stock.read",
        "resource": {"type": "stock", "id": "1", "attributes": {"outlet": "a"}},
        "context": {"x": 1},
    }


@pytest.mark.parametrize(
    "data",
    [
        {"allowed": "false", "reason": "role"},
        {"allowed": 1, "reason": "role"},
        {"reason": "role"},
        {"allowed": True, "reason": "other"},
        {"allowed": True, "reason": []},
        {"allowed": True, "reason": "role", "by": 1},
        [],
        "x",
    ],
)
def test_a_broken_decision_never_allows(issuer, data):
    issuer.answers[CHECK] = Answer(200, json.dumps({"data": data}))
    with pytest.raises(Unexpected):
        check(HttpTransport().post_json_bearer, issuer.url, "a.b.c", "p", RESOURCE, {})


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (Answer(401), Unauthorized),
        (Answer(403), Forbidden),
        (Answer(503), Unexpected),
        (Answer(307, "", {"Location": "/elsewhere"}), Unexpected),
        (Answer(how="drop"), Unavailable),
    ],
)
def test_no_decision(issuer, answer, expected):
    issuer.answers[CHECK] = answer
    with pytest.raises(expected):
        check(HttpTransport().post_json_bearer, issuer.url, "a.b.c", "p", RESOURCE, {})
    assert len(issuer.requests) == 1


@pytest.mark.parametrize("token", ["", "a b", "a\r\nX-Other: 1", "\u00e9"])
def test_what_cannot_be_a_token_is_not_sent(issuer, token):
    with pytest.raises(Unauthorized):
        check(HttpTransport().post_json_bearer, issuer.url, token, "p", RESOURCE, {})
    assert issuer.requests == []

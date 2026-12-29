"""The access token check and the permission check over HTTP."""

import base64
import json

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fake_issuer import CLIENT_ID, PERSON, PROJECT, Answer, b64url, jwk, private_key

from centarisone.core import (
    DiscoveryError,
    HttpTransport,
    InvalidArgument,
    JwksError,
    JwkSet,
    Unavailable,
    verify_signature,
)
from centarisone.core.jwt import header_kid
from centarisone.verify import (
    Forbidden,
    RejectReason,
    Resource,
    Unauthorized,
    Unexpected,
    Verifier,
    VerifyError,
)
from centarisone.verify import check_permission as check
from centarisone.verify.authz import decode_response

CHECK = "/api/v1/authz/check"
RESOURCE = Resource("stock", "1", {"outlet": "a"})


def envelope(data):
    return json.dumps({"type": "success", "code": "success", "message": "m", "data": data, "errors": []})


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
    token = f"{b64url(b'[' * 200_000)}.e30.AA"
    assert verify_signature(token, JwkSet()).outcome == "malformed"


def test_any_failure_of_an_own_transport_is_unavailable(issuer):
    def get(url):
        raise RuntimeError("with a request in it")

    with pytest.raises(Unavailable) as refused:
        Verifier(issuer.url, "1", get).verify_access_token(issuer.access_token(CLIENT_ID, PERSON))
    assert "request in it" not in str(refused.value)
    assert refused.value.__context__ is refused.value.__cause__ is None


def test_wrong_settings_and_no_request_when_a_verifier_is_made(issuer):
    for url, audience in [
        (issuer.url, ""),
        (issuer.url, " "),
        (issuer.url, None),
        ("http://auth.example.com", "1"),
        ("https://user@auth.example.com", "1"),
        ("https://auth.example.com?", "1"),
    ]:
        with pytest.raises(InvalidArgument):
            Verifier(url, audience)
    Verifier(issuer.url, "1")
    assert issuer.requests == []


def test_documents_that_are_not_json(issuer):
    issuer.answers["/.well-known/openid-configuration"] = Answer(200, "<html>")
    with pytest.raises(DiscoveryError):
        Verifier(issuer.url, "1").verify_access_token(issuer.access_token(CLIENT_ID, PERSON))
    issuer.answers = {"/oauth/v2/keys": Answer(200, "<html>")}
    with pytest.raises(Unavailable):
        Verifier(issuer.url, "1").verify_access_token(issuer.access_token(CLIENT_ID, PERSON))


def test_only_usable_keys_are_kept():
    good = jwk(private_key(), "a")
    others = [
        1,
        {"kty": "EC", "kid": "ec"},
        {"kty": "RSA"},
        good | {"n": "AQAB"},
        good | {"n": "\u00e9"},
        good | {"kid": ""},
        jwk(rsa.generate_private_key(public_exponent=65537, key_size=1024), "short"),
        good | {"alg": "RS512"},
        good | {"use": "enc"},
    ]
    assert [k.kid for k in JwkSet.from_dict({"keys": [*others, good]}).keys] == ["a"]


@pytest.mark.parametrize("document", [None, [], {}, {"keys": {}}])
def test_a_broken_key_set(document):
    with pytest.raises(JwksError):
        JwkSet.from_dict(document)


def test_permission_check(issuer):
    issuer.answers[CHECK] = Answer(200, envelope({"allowed": True, "reason": "role", "by": "m"}))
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
        [],
        "x",
    ],
)
def test_a_broken_decision_never_allows(issuer, data):
    issuer.answers[CHECK] = Answer(200, envelope(data))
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


def test_a_decision_is_not_a_condition():
    for allowed, reason in ((True, "role"), (False, "no_grant")):
        decision = decode_response(200, envelope({"allowed": allowed, "reason": reason}))
        with pytest.raises(TypeError, match="allowed"):
            bool(decision)


def test_by_never_refuses_a_decision():
    wrong_type = decode_response(200, envelope({"allowed": True, "reason": "role", "by": 1}))
    assert wrong_type.allowed and wrong_type.by is None
    assert decode_response(200, envelope({"allowed": False, "reason": "no_grant", "by": "x"})).by is None


def test_resource_and_context_can_be_left_out(issuer):
    issuer.answers[CHECK] = Answer(200, envelope({"allowed": False, "reason": "no_grant"}))
    assert not check(HttpTransport().post_json_bearer, issuer.url, "a.b.c", "p").allowed
    assert json.loads(issuer.sent_to(CHECK)[0].body) == {"permission": "p"}


def test_the_token_goes_only_to_an_https_issuer():
    def post(*args):
        raise AssertionError

    with pytest.raises(InvalidArgument):
        check(post, "http://auth.example.com", "a.b.c", "p")


@pytest.mark.parametrize(
    "header",
    [
        {"alg": "RS512", "kid": "x"},
        {"alg": "none", "kid": "x"},
        {"alg": "RS256", "kid": "x", "crit": ["exp"]},
    ],
)
def test_what_no_key_can_make_valid_causes_no_fetch(issuer, header):
    token = f"{b64url(json.dumps(header).encode())}.e30.AA"
    with pytest.raises(VerifyError):
        Verifier(issuer.url, "1").verify_access_token(token)
    assert issuer.requests == []


def test_a_typ_of_null_is_not_an_absent_one():
    token = pyjwt.encode({"a": 1}, private_key(), "RS256", headers={"kid": "a", "typ": None})
    header = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))
    outcome = verify_signature(token, JwkSet.from_dict({"keys": [jwk(private_key(), "a")]}))
    assert outcome.ok
    assert outcome.typ == ("" if "typ" in header else None)


@pytest.mark.parametrize("part", [0, 1, 2])
def test_unused_bits_in_a_segment_are_refused(part):
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    keys = JwkSet.from_dict({"keys": [jwk(private_key(), "a")]})
    # Header and claims of a length that leaves bits unused, as a 256-byte signature always does.
    header = {"alg": "RS256", "kid": "a", "x": ""}
    while len(json.dumps(header)) % 3 == 0:
        header["x"] += "x"
    segments = [b64url(json.dumps(header).encode()), b64url(b'{"a": 100}')]
    signed = ".".join(segments)
    assert len(segments[1]) % 4 != 0
    signature = private_key().sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256())
    segments.append(b64url(signature))
    assert verify_signature(".".join(segments), keys).ok

    last = segments[part][-1]
    changed = segments[part][:-1] + alphabet[alphabet.index(last) ^ 1]
    assert base64.urlsafe_b64decode(changed + "==") == base64.urlsafe_b64decode(segments[part] + "==")
    segments[part] = changed
    if part < 2:
        # Signed as changed, so that only the encoding is wrong.
        signature = private_key().sign(".".join(segments[:2]).encode(), padding.PKCS1v15(), hashes.SHA256())
        segments[2] = b64url(signature)
    assert verify_signature(".".join(segments), keys).outcome == "malformed"
    assert header_kid(".".join(segments)) is None  # refused here, whatever PyJWT does


def test_an_api_keeps_the_pause_for_every_token(issuer):
    """Anyone can send a token to an API, so a key that is new waits for the pause to end."""
    verifier = Verifier(issuer.url, PROJECT)
    verifier.verify_access_token(issuer.access_token(CLIENT_ID, PERSON))
    issuer.kid = "never-published"
    with pytest.raises(VerifyError):
        verifier.verify_access_token(issuer.access_token(CLIENT_ID, PERSON))
    issuer.published.append(jwk(private_key(), "key-2"))
    issuer.kid = "key-2"
    fetches = len(issuer.sent_to("/oauth/v2/keys"))
    with pytest.raises(VerifyError):
        verifier.verify_access_token(issuer.access_token(CLIENT_ID, PERSON))
    assert len(issuer.sent_to("/oauth/v2/keys")) == fetches


@pytest.mark.parametrize("name", ["email", "name", "org_id", "roles", "permissions"])
def test_null_is_a_wrong_type_for_an_optional_claim(issuer, name):
    segments = issuer.access_token(CLIENT_ID, PERSON).split(".")
    claims = json.loads(base64.urlsafe_b64decode(segments[1] + "==")) | {name: None}
    token = pyjwt.encode(claims, private_key(), "RS256", headers={"kid": "key-1", "typ": "at+jwt"})
    with pytest.raises(VerifyError) as refused:
        Verifier(issuer.url, PROJECT).verify_access_token(token)
    assert refused.value.reason == RejectReason.MALFORMED_CLAIMS

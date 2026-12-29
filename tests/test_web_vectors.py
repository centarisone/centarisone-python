"""contract/auth/pkce/web-client.md: each vector goes through the public client."""

import json
from urllib.parse import parse_qsl, urlsplit

import pytest
from fake_issuer import jwk, private_key
from vectors import vector_params

from centarisone._sign_in import post_for_tokens
from centarisone.web import (
    InvalidArgument,
    InvalidClient,
    InvalidGrant,
    Unavailable,
    UnexpectedAnswer,
    WebClient,
    client,
    is_web_redirect_uri,
)

ISSUER = "https://auth.example.com"
SETTINGS = {
    "issuer_url": ISSUER,
    "client_id": "client",
    "client_secret": "secret",
    "redirect_uri": "https://app.example.com/callback",
    "project_number": "1234567890123456",
}


class Wire:
    def __init__(self, status=200, body="", **endpoints):
        self.calls = []
        self.answer = (status, body)
        self.document = {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/authorize",
            "token_endpoint": f"{ISSUER}/token",
            "jwks_uri": f"{ISSUER}/keys",
        } | endpoints

    def get(self, url):
        self.calls.append((url,))
        return 200, json.dumps(
            {"keys": [jwk(private_key(), "a")]} if url.endswith("/keys") else self.document
        )

    def post(self, *args):
        self.calls.append(args)
        return self.answer


def make(wire, **settings):
    return WebClient(**SETTINGS | settings, http_get=wire.get, http_post_form=wire.post)


def query(url):
    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True, strict_parsing=True)
    assert len(dict(pairs)) == len(pairs)
    return dict(pairs)


@pytest.mark.parametrize("case", vector_params("pkce/testcases/web-redirect-uri.json"))
def test_redirect_uri(case):
    assert is_web_redirect_uri(case["redirect_uri"]) == case["allowed"]
    wire = Wire()
    if case["allowed"]:
        make(wire, redirect_uri=case["redirect_uri"])
    else:
        with pytest.raises(InvalidArgument):
            make(wire, redirect_uri=case["redirect_uri"])
    assert wire.calls == []


@pytest.mark.parametrize("case", vector_params("pkce/testcases/authorize-url.json"))
def test_authorize_url(case, monkeypatch):
    given = dict(case["input"])
    random = iter([given.pop("state"), given.pop("nonce")])
    monkeypatch.setattr(client, "generate_opaque_token", lambda: next(random))
    verifier = given.pop("code_verifier")
    monkeypatch.setattr(client, "generate_code_verifier", lambda: verifier)
    endpoint = given.pop("authorization_endpoint")
    wire = Wire(authorization_endpoint=endpoint)
    web = make(wire, client_id=given.pop("client_id"), redirect_uri=given.pop("redirect_uri"))
    if "scope" in given:
        given["scopes"] = given.pop("scope").split(" ")

    if case.get("error"):
        with pytest.raises(InvalidArgument):
            web.begin_login(**given)
        assert wire.calls == []
        return
    attempt = web.begin_login(**given)
    assert attempt.authorize_url.startswith(f"{endpoint}?")
    assert query(attempt.authorize_url) == case["params"]
    assert attempt.code_verifier == verifier


@pytest.mark.parametrize("case", vector_params("pkce/testcases/sign-out-url.json"))
def test_sign_out_url(case):
    given = dict(case["input"])
    endpoint = given.pop("end_session_endpoint")
    web = make(Wire(end_session_endpoint=endpoint), client_id=given.pop("client_id"))
    url = web.sign_out_url(**given)
    assert url.startswith(f"{endpoint}?")
    assert query(url) == case["params"]


@pytest.mark.parametrize("case", vector_params("pkce/testcases/basic-auth.json"))
def test_basic_auth(case):
    wire = Wire(400)
    web = make(wire, client_id=case["client_id"], client_secret=case["client_secret"])
    with pytest.raises(UnexpectedAnswer):
        web.client_credentials()
    url, form, authorization = wire.calls[-1]
    assert authorization == case["authorization"]
    assert form == {"grant_type": "client_credentials"}


OUTCOMES = {
    "invalid_grant": InvalidGrant,
    "invalid_client": InvalidClient,
    "unavailable": Unavailable,
    "unexpected": UnexpectedAnswer,
}


@pytest.mark.parametrize("case", vector_params("pkce/testcases/token-response.json"))
def test_token_response(case):
    answer = (case["status"], case["body"])
    if case["outcome"] == "tokens":
        tokens = post_for_tokens(lambda: answer)
        for name in ("access_token", "id_token", "refresh_token", "expires_in"):
            assert getattr(tokens, name) == case.get(name)
        return
    wire = Wire(*answer)
    with pytest.raises(OUTCOMES[case["outcome"]]) as refused:
        make(wire).client_credentials()
    if case["body"]:
        assert case["body"] not in str(refused.value)
    assert sum(len(call) == 3 for call in wire.calls) == 1

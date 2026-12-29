"""The desktop client against a fake issuer on loopback."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest
from fake_issuer import DESKTOP_CLIENT_ID, PERSON, PROJECT, Answer, jwk, private_key

from centarisone.core import InvalidArgument
from centarisone.pkce import (
    AttemptMismatch,
    CallbackIssuerMismatch,
    IdTokenInvalid,
    InvalidGrant,
    LoginAttempt,
    MalformedTokenResponse,
    MissingIdToken,
    NonLoopbackRedirect,
    PkceClient,
    StateMismatch,
    Unavailable,
    UnexpectedAnswer,
)

REDIRECT = "http://127.0.0.1:54321/callback"
SCOPES = ["openid", "offline_access"]


def made_for(issuer, client_id=DESKTOP_CLIENT_ID):
    return LoginAttempt("state", "nonce", "v" * 43, REDIRECT, "https://x", issuer.url, client_id)


@pytest.fixture
def desktop(issuer):
    return PkceClient(issuer.url, DESKTOP_CLIENT_ID)


def test_a_whole_sign_in_without_a_secret(desktop, issuer):
    attempt = LoginAttempt.from_dict(desktop.begin_login(REDIRECT, SCOPES).to_dict())
    callback = issuer.authorize(attempt.authorize_url)
    tokens = desktop.exchange_code(attempt, callback["code"], callback["state"], callback["iss"])
    assert tokens.id_claims.sub == PERSON
    assert tokens.refresh_token
    [sent] = issuer.token_requests()
    assert sent.form == {
        "grant_type": "authorization_code",
        "code": callback["code"],
        "redirect_uri": REDIRECT,
        "code_verifier": attempt.code_verifier,
        "client_id": DESKTOP_CLIENT_ID,
    }
    assert "Authorization" not in sent.headers
    with pytest.raises(InvalidGrant):
        desktop.exchange_code(attempt, callback["code"], callback["state"], callback["iss"])


@pytest.mark.parametrize(
    ("changes", "typ", "reason"),
    [
        ({"iss": "https://evil.example.com"}, "JWT", "wrong_issuer"),
        ({"aud": PROJECT}, "JWT", "wrong_audience"),
        ({"exp": 1}, "JWT", "expired"),
        ({"nonce": "other"}, "JWT", "wrong_nonce"),
        ({"sub": None}, "JWT", "no_subject"),
        ({}, "at+jwt", "wrong_typ"),
    ],
)
def test_a_wrong_id_token(desktop, issuer, changes, typ, reason):
    issuer.id_changes, issuer.id_typ = changes, typ
    attempt = desktop.begin_login(REDIRECT, SCOPES)
    callback = issuer.authorize(attempt.authorize_url)
    with pytest.raises(IdTokenInvalid) as refused:
        desktop.exchange_code(attempt, callback["code"], callback["state"], callback["iss"])
    assert refused.value.reason == reason


@pytest.mark.parametrize(
    ("state", "iss", "expected"),
    [
        ("other", "", StateMismatch),
        ("\u00e9", "", StateMismatch),
        (None, "", StateMismatch),
        ("state", None, CallbackIssuerMismatch),
        ("state", "", CallbackIssuerMismatch),
        ("state", "https://evil.example.com", CallbackIssuerMismatch),
    ],
)
def test_a_wrong_callback_sends_nothing(desktop, issuer, state, iss, expected):
    attempt = made_for(issuer)
    with pytest.raises(expected):
        desktop.exchange_code(attempt, "code", state, iss)
    with pytest.raises(expected):
        desktop.check_callback(attempt, state, iss)
    assert issuer.requests == []


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (Answer(500), Unavailable),
        (Answer(how="drop"), Unavailable),
        (Answer(307, "", {"Location": "/elsewhere"}), UnexpectedAnswer),
        (Answer(200, "no"), MalformedTokenResponse),
        (Answer(200, json.dumps({"access_token": "a", "token_type": "Bearer"})), MissingIdToken),
    ],
)
def test_a_code_is_sent_exactly_once(desktop, issuer, answer, expected):
    issuer.answers["/oauth/v2/token"] = answer
    attempt = made_for(issuer)
    with pytest.raises(expected):
        desktop.exchange_code(attempt, "code", "state", issuer.url)
    assert len(issuer.token_requests()) == 1
    assert issuer.sent_to("/elsewhere") == []


@pytest.mark.parametrize(
    "uri",
    [
        "http://127.0.0.2:5000/callback",
        "http://127.0.0.1:x/callback",
        "http://127.0.0.1:5000/callback#",
        "http://@127.0.0.1:5000/callback",
        "http://127.0.0.1:5000\\@evil.example/callback",
        "http://[::1/callback",
    ],
)
def test_other_addresses_that_look_like_loopback(desktop, uri):
    with pytest.raises(NonLoopbackRedirect):
        desktop.begin_login(uri, SCOPES)


def test_no_request_before_the_first_use(desktop, issuer):
    assert issuer.requests == []


def test_what_is_refused_before_any_request(desktop, issuer):
    with pytest.raises(AttemptMismatch):
        desktop.exchange_code(made_for(issuer, "other"), "code", "state", issuer.url)
    with pytest.raises(InvalidArgument):
        desktop.exchange_code(made_for(issuer), "", "state", issuer.url)
    with pytest.raises(InvalidArgument):
        desktop.begin_login(REDIRECT, ["email"])
    with pytest.raises(InvalidArgument):
        PkceClient(issuer.url, "")
    with pytest.raises(InvalidArgument):
        PkceClient("http://auth.example.com", DESKTOP_CLIENT_ID)
    desktop.check_callback(made_for(issuer), "state", issuer.url)
    assert issuer.requests == []


def test_the_default_scopes(desktop):
    url = desktop.begin_login(REDIRECT).authorize_url
    assert parse_qs(urlsplit(url).query)["scope"] == ["openid email profile offline_access"]


def test_a_rotation_during_the_pause_costs_no_code(desktop, issuer):
    def sign_in():
        attempt = desktop.begin_login(REDIRECT)
        callback = issuer.authorize(attempt.authorize_url)
        return desktop.exchange_code(attempt, callback["code"], callback["state"], callback["iss"])

    issuer.kid = "never-published"
    for _ in range(2):  # the second one with a set that is fresh
        with pytest.raises(IdTokenInvalid):
            sign_in()
    issuer.published.append(jwk(private_key(), "key-2"))
    issuer.kid = "key-2"
    assert sign_in().id_claims.sub == PERSON

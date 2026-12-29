"""The desktop client against a fake issuer on loopback."""

import json

import pytest
from fake_issuer import DESKTOP_CLIENT_ID, PERSON, PROJECT, Answer

from centarisone.pkce import (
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
        desktop.exchange_code(attempt, callback["code"], callback["state"])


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
        desktop.exchange_code(attempt, callback["code"], callback["state"])
    assert refused.value.reason == reason


@pytest.mark.parametrize(
    ("state", "iss", "expected"),
    [
        ("other", None, StateMismatch),
        ("\u00e9", None, StateMismatch),
        (None, None, StateMismatch),
        ("state", "https://evil.example.com", CallbackIssuerMismatch),
    ],
)
def test_a_wrong_callback_sends_nothing(desktop, issuer, state, iss, expected):
    before = len(issuer.requests)
    attempt = LoginAttempt("state", "nonce", "v" * 43, REDIRECT, "https://x")
    with pytest.raises(expected):
        desktop.exchange_code(attempt, "code", state, iss)
    assert len(issuer.requests) == before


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
    attempt = LoginAttempt("state", "nonce", "v" * 43, REDIRECT, "https://x")
    with pytest.raises(expected):
        desktop.exchange_code(attempt, "code", "state")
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

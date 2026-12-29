"""Marked secrets go through every call and every error path, and must not come out in an error, a
log line, printed output or debug output."""

import base64
import json
import logging
import traceback
from urllib.parse import quote_plus

import pytest
from fake_issuer import CLIENT_ID, CLIENT_SECRET, DESKTOP_CLIENT_ID, PROJECT, Answer

from centarisone.core import HttpTransport, Unavailable
from centarisone.pkce import PkceClient
from centarisone.verify import Resource, check_permission
from centarisone.web import CentarisoneError, LoginAttempt, WebClient

MARK = "SENTINEL"
SECRET = f"{MARK}-secret:+"
BASIC = base64.b64encode(f"{quote_plus(CLIENT_ID)}:{quote_plus(SECRET)}".encode()).decode()
ATTEMPT = LoginAttempt(
    f"{MARK}-state",
    f"{MARK}-nonce",
    f"{MARK}-verifier".ljust(43, "v"),
    "http://127.0.0.1/cb",
    f"https://x?{MARK}",
)


def echo(**changes):
    """An answer that says back everything it got, in every place an error might show."""
    body = {
        "error": f"{MARK}_echo",
        "error_description": MARK,
        "access_token": f"{MARK}.at.x",
        "id_token": f"{MARK}.id.x",
        "refresh_token": f"{MARK}-rt",
        "token_type": "Bearer",
        "expires_in": 900,
        "data": {"allowed": MARK, "reason": MARK, "by": MARK},
    }
    return json.dumps(body | changes)


class Leaky(Exception):
    pass


def raising(*args):
    raise Leaky(MARK, args)


ANSWERS = {
    "tokens_that_do_not_verify": Answer(200, echo()),
    "wrong_token_type": Answer(200, echo(token_type=MARK)),
    "expires_in_as_text": Answer(200, echo(expires_in=MARK)),
    "not_json": Answer(200, f"<{MARK}>"),
    "bad_request": Answer(400, echo()),
    "bad_request_text": Answer(400, MARK),
    "invalid_grant": Answer(400, echo(error="invalid_grant")),
    "invalid_client": Answer(401, echo(error="invalid_client")),
    "forbidden": Answer(403, echo()),
    "server_error": Answer(500, echo()),
    "limited": Answer(429, echo()),
    "redirect": Answer(302, echo(), {"Location": f"/{MARK}"}),
    "too_large": Answer(200, MARK * 200_000),
    "dropped": Answer(how="drop"),
    "real": None,
    "transport_raises": raising,
}


def everything_in(error):
    seen, queue, text = set(), [error], []
    while queue:
        e = queue.pop()
        if e is None or id(e) in seen:
            continue
        seen.add(id(e))
        text += [str(e), repr(e), repr(e.args), repr(vars(e)), *traceback.format_exception(e)]
        queue += [e.__cause__, e.__context__]
    return "\n".join(text)


@pytest.mark.parametrize("name", ANSWERS)
def test_no_secret_comes_out(issuer, monkeypatch, caplog, capfd, name):
    monkeypatch.setattr("fake_issuer.CLIENT_SECRET", SECRET)
    caplog.set_level(logging.DEBUG)
    answer = ANSWERS[name]
    own = {}
    if callable(answer):
        own = {"http_post_form": answer}
    elif answer is not None:
        for path in ("/oauth/v2/token", "/oauth/v2/revoke", "/api/v1/authz/check"):
            issuer.answers[path] = answer

    web = WebClient(
        issuer_url=issuer.url,
        client_id=CLIENT_ID,
        client_secret=SECRET,
        redirect_uri="https://app.example.com/callback",
        project_number=PROJECT,
        **own,
    )
    desktop = PkceClient(issuer.url, DESKTOP_CLIENT_ID, **own)
    post_json = own.get("http_post_form", HttpTransport().post_json_bearer)
    calls = [
        lambda: web.begin_login(login_hint="x"),
        lambda: web.exchange_code(ATTEMPT, f"{MARK}-code", ATTEMPT.state),
        lambda: web.exchange_code(ATTEMPT, f"{MARK}-code", f"{MARK}-other"),
        lambda: web.exchange_code(ATTEMPT, f"{MARK}-code\udc80", ATTEMPT.state),
        lambda: web.exchange_code(ATTEMPT, f"{MARK}-code", ATTEMPT.state, f"https://{MARK}"),
        lambda: web.refresh(f"{MARK}-rt"),
        lambda: web.revoke(f"{MARK}-rt"),
        web.client_credentials,
        lambda: desktop.exchange_code(ATTEMPT, f"{MARK}-code", ATTEMPT.state),
        lambda: desktop.exchange_code(ATTEMPT, f"{MARK}-code", f"{MARK}-other"),
        lambda: LoginAttempt.from_dict({"state": MARK}),
        lambda: check_permission(post_json, issuer.url, f"{MARK}.a.b", "p", Resource("t", "1", {}), {}),
        lambda: check_permission(post_json, issuer.url, f"{MARK} a", "p", Resource("t", "1", {}), {}),
    ]
    shown, errors = [repr(web), repr(desktop), repr(ATTEMPT), str(ATTEMPT), f"{ATTEMPT!r}"], 0
    for call in calls:
        try:
            shown.append(repr(call()))
        except CentarisoneError as e:
            errors += 1
            shown.append(everything_in(e))
    assert errors >= 6

    out = capfd.readouterr()
    text = "\n".join([*shown, caplog.text, out.out, out.err])
    assert MARK not in text
    assert BASIC not in text


def test_the_results_of_a_real_sign_in_show_nothing(issuer, caplog):
    caplog.set_level(logging.DEBUG)
    web = WebClient(
        issuer_url=issuer.url,
        client_id=CLIENT_ID,
        client_secret=CLIENT_SECRET,
        redirect_uri="https://app.example.com/callback",
        project_number=PROJECT,
    )
    attempt = web.begin_login()
    callback = issuer.authorize(attempt.authorize_url)
    tokens = web.exchange_code(attempt, **callback)
    newer = web.refresh(tokens.refresh_token)
    service = web.client_credentials()
    shown = "\n".join(repr(x) for x in (web, attempt, tokens, tokens.id_claims, newer, service)) + caplog.text
    secrets = [
        CLIENT_SECRET,
        attempt.state,
        attempt.nonce,
        attempt.code_verifier,
        callback["code"],
        tokens.access_token,
        tokens.id_token,
        tokens.refresh_token,
        newer.access_token,
        newer.refresh_token,
        service.access_token,
    ]
    assert [s for s in secrets if s in shown] == []


def test_the_sentinel_test_can_fail():
    try:
        try:
            raising("x")
        except Leaky:
            raise Unavailable("x") from None
    except Unavailable as e:
        assert MARK in everything_in(e)

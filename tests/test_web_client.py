"""The web client against a fake issuer on loopback."""

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qsl, urlsplit

import pytest
from fake_issuer import CLIENT_ID, CLIENT_SECRET, PERSON, PROJECT, Answer, jwk, private_key

from centarisone.core import DiscoveryError, HttpTransport, IssuerMismatchError
from centarisone.core.errors import FetchUnavailable
from centarisone.web import (
    AttemptMismatch,
    CallbackIssuerMismatch,
    IdTokenInvalid,
    InvalidArgument,
    InvalidClient,
    InvalidGrant,
    LoginAttempt,
    MissingEndpoint,
    MissingIdToken,
    Organization,
    ServiceClient,
    StateMismatch,
    Unavailable,
    UnexpectedAnswer,
    VerifyError,
    WebClient,
)

DISCOVERY = "/.well-known/openid-configuration"
TOKEN = "/oauth/v2/token"
REVOKE = "/oauth/v2/revoke"


@pytest.fixture
def settings(issuer):
    return {
        "issuer_url": issuer.url,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "redirect_uri": "https://app.example.com/callback",
        "project_number": PROJECT,
    }


@pytest.fixture
def web(settings):
    return WebClient(**settings)


def sign_in(web, issuer, **options):
    attempt = web.begin_login(**options)
    callback = issuer.authorize(attempt.authorize_url)
    return web.exchange_code(attempt, callback["code"], callback["state"], callback["iss"])


def test_a_whole_sign_in(web, issuer, settings):
    attempt = web.begin_login(organization_number="2000000000000001")
    stored = json.dumps(attempt.to_dict())
    callback = issuer.authorize(attempt.authorize_url)

    # The callback reaches another process: another client, and the attempt made again.
    other = WebClient(**settings)
    tokens = other.exchange_code(LoginAttempt.from_dict(json.loads(stored)), **callback)
    assert tokens.access_claims.sub == tokens.id_claims.sub == PERSON
    assert tokens.id_claims.organizations == [Organization("2000000000000001", "one", "One")]
    assert tokens.expires_in == 900
    [sent] = issuer.token_requests()
    assert sent.form == {
        "grant_type": "authorization_code",
        "code": callback["code"],
        "redirect_uri": settings["redirect_uri"],
        "code_verifier": attempt.code_verifier,
    }
    assert CLIENT_SECRET not in sent.body

    newer = other.refresh(tokens.refresh_token)
    assert newer.refresh_token != tokens.refresh_token
    assert newer.access_claims.sub == PERSON

    other.revoke(newer.refresh_token)
    assert issuer.revoked == [newer.refresh_token]
    assert issuer.sent_to(REVOKE)[0].form == {
        "token": newer.refresh_token,
        "token_type_hint": "refresh_token",
    }
    url = urlsplit(other.sign_out_url(id_token=tokens.id_token, return_to="https://app.example.com/bye"))
    assert dict(parse_qsl(url.query))["id_token_hint"] == tokens.id_token


def test_no_refresh_token_without_offline_access(web, issuer):
    assert sign_in(web, issuer, scopes=["openid"]).refresh_token is None


def test_client_credentials(web, issuer):
    token = web.client_credentials()
    assert token.access_claims.sub == token.access_claims.client_id == CLIENT_ID
    assert issuer.token_requests()[0].form == {"grant_type": "client_credentials"}


@pytest.fixture
def service_settings(settings):
    return {name: value for name, value in settings.items() if name != "redirect_uri"}


def test_a_service_needs_no_redirect_uri(service_settings, issuer):
    service = ServiceClient(**service_settings)
    assert issuer.requests == []
    token = service.client_credentials()
    assert token.access_claims.sub == token.access_claims.client_id == CLIENT_ID
    assert token.access_claims.aud == PROJECT
    [sent] = issuer.token_requests()
    assert sent.form == {"grant_type": "client_credentials"}
    assert CLIENT_SECRET not in sent.body


def test_a_service_can_bring_its_own_transport(service_settings, issuer):
    asked = []

    def http_get(url):
        asked.append(url)
        return HttpTransport().get(url)

    def http_post_form(url, form, authorization):
        asked.append(url)
        return HttpTransport().post_form(url, form, authorization)

    service = ServiceClient(**service_settings, http_get=http_get, http_post_form=http_post_form)
    service.client_credentials()
    assert [url.removeprefix(issuer.url) for url in asked] == [DISCOVERY, "/oauth/v2/keys", TOKEN]
    assert repr(service) == f"ServiceClient(issuer_url={issuer.url!r}, client_id={CLIENT_ID!r})"


def test_a_service_refuses_the_token_of_a_person(service_settings, issuer):
    issuer.access_changes = {"sub": PERSON}
    with pytest.raises(VerifyError) as refused:
        ServiceClient(**service_settings).client_credentials()
    assert refused.value.reason == "wrong_subject"


@pytest.mark.parametrize(
    "wrong",
    [
        {"issuer_url": "http://auth.example.com"},
        {"client_id": ""},
        {"client_secret": " "},
        {"project_number": "123456789012345"},
    ],
)
def test_a_service_with_wrong_settings_is_refused(service_settings, wrong):
    with pytest.raises(InvalidArgument, match=next(iter(wrong)).removesuffix("_url")):
        ServiceClient(**service_settings | wrong)


def test_is_available_asks_every_time(web, issuer):
    assert web.is_available()
    assert web.is_available()
    assert len(issuer.sent_to(DISCOVERY)) == 2
    issuer.answers[DISCOVERY] = Answer(503)
    assert not web.is_available()
    issuer.answers[DISCOVERY] = Answer(200, "{}")
    assert not web.is_available()


def test_is_available_with_a_transport_that_gives_no_text(settings, capfd):
    assert not WebClient(**settings, http_get=lambda url: (200, None)).is_available()
    assert capfd.readouterr().err == ""


def test_is_available_says_no_after_3_seconds(settings):
    release = threading.Event()

    def stuck(url):
        release.wait(20)
        return 200, "{}"

    started = time.monotonic()
    try:
        assert not WebClient(**settings, http_get=stuck).is_available()
        assert 2.9 < time.monotonic() - started < 5
    finally:
        release.set()


def test_many_callers_share_one_request_while_centarisone_hangs(settings):
    release = threading.Event()
    asked = []

    def stuck(url):
        asked.append(url)
        release.wait(20)
        return 200, "{}"

    web = WebClient(**settings, http_get=stuck)
    try:
        started = time.monotonic()
        with ThreadPoolExecutor(20) as pool:
            assert not any(pool.map(lambda _: web.is_available(), range(40)))
        assert time.monotonic() - started < 5
        assert len(asked) == 1
        assert [t.daemon for t in threading.enumerate() if t.name == "centarisone-available"] == [True]
    finally:
        release.set()


def test_is_available_starts_again_after_a_request_that_never_ends(settings, monkeypatch):
    monkeypatch.setattr("centarisone.core.probe.WAIT_SECS", 0.1)
    monkeypatch.setattr("centarisone.core.probe.GIVE_UP_SECS", 0.2)
    release = threading.Event()
    asked = []

    def stuck(url):
        asked.append(url)
        release.wait(20)
        return 200, "{}"

    web = WebClient(**settings, http_get=stuck)
    try:
        assert not web.is_available()
        time.sleep(0.15)
        assert not web.is_available()
        assert len(asked) == 2
    finally:
        release.set()


def test_is_available_without_a_thread_to_spare(web, monkeypatch):
    def refuse(self):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", refuse)
    assert not web.is_available()


def test_client_credentials_for_another_subject(web, issuer):
    issuer.access_changes = {"sub": PERSON}
    with pytest.raises(VerifyError) as refused:
        web.client_credentials()
    assert refused.value.reason == "wrong_subject"


@pytest.mark.parametrize(
    "wrong",
    [
        {"client_id": ""},
        {"client_id": " "},
        {"client_secret": ""},
        {"client_secret": " "},
        {"client_secret": "a\udc80"},
        {"client_secret": None},
        {"project_number": "123456789012345"},
        {"project_number": "12345678901234567"},
        {"project_number": "1234567890123456\n"},
        {"project_number": "\u0661" * 16},
        {"project_number": 1234567890123456},
        {"redirect_uri": "http://app.example.com/callback"},
        {"redirect_uri": "https://app.example.com\\@evil.example/callback"},
        {"redirect_uri": "https://app.example.com:x/callback"},
        {"redirect_uri": "https://app.exam\nple.com/callback"},
        {"issuer_url": "http://auth.example.com"},
        {"issuer_url": "auth.example.com"},
        {"issuer_url": ""},
        {"issuer_url": "https://user:password@auth.example.com"},
    ],
)
def test_wrong_settings_are_refused_before_any_request(issuer, settings, wrong):
    with pytest.raises(InvalidArgument) as refused:
        WebClient(**settings | wrong)
    assert refused.value.__context__ is None
    assert issuer.requests == []


def test_no_request_before_the_first_use(web, issuer):
    assert issuer.requests == []


@pytest.mark.parametrize(
    "options",
    [
        {"organization_number": "123"},
        {"organization_number": "2000000000000001\n"},
        {"organization_number": ""},
        {"scopes": []},
        {"scopes": ["email"]},
        {"scopes": "openid"},
    ],
)
def test_wrong_options_are_refused_before_any_request(web, issuer, options):
    with pytest.raises(InvalidArgument):
        web.begin_login(**options)
    assert issuer.requests == []


def made_for(issuer_url, state="state", client_id=CLIENT_ID):
    redirect = "https://app.example.com/callback"
    return LoginAttempt(state, "nonce", "v" * 43, redirect, "https://x", issuer_url, client_id)


ATTEMPT = made_for("https://auth.example.com")


@pytest.fixture
def attempt(issuer):
    return made_for(issuer.url)


@pytest.mark.parametrize("state", ["", "other", "stat\u00e9", "\udc80", None])
def test_a_wrong_state_sends_nothing(web, issuer, attempt, state):
    with pytest.raises(StateMismatch):
        web.exchange_code(attempt, "code", state, issuer.url)
    with pytest.raises(StateMismatch):
        web.check_callback(attempt, state, issuer.url)
    assert issuer.requests == []


def test_an_empty_state_on_both_sides_is_refused(web, issuer):
    with pytest.raises(StateMismatch):
        web.exchange_code(made_for(issuer.url, state=""), "code", "", issuer.url)
    assert issuer.requests == []


@pytest.mark.parametrize("iss", [None, "", "https://evil.example.com"])
def test_a_callback_of_another_issuer_sends_nothing(web, issuer, attempt, iss):
    with pytest.raises(CallbackIssuerMismatch):
        web.exchange_code(attempt, "code", "state", iss)
    with pytest.raises(CallbackIssuerMismatch):
        web.check_callback(attempt, "state", iss)
    assert issuer.requests == []


@pytest.mark.parametrize("code", ["", " ", None, "\udc80"])
def test_an_empty_code_sends_nothing(web, issuer, attempt, code):
    with pytest.raises(InvalidArgument):
        web.exchange_code(attempt, code, "state", issuer.url)
    assert issuer.requests == []


def test_an_attempt_of_another_client_sends_nothing(web, issuer):
    for other in (made_for(issuer.url, client_id="other"), made_for("https://auth.example.com")):
        with pytest.raises(AttemptMismatch):
            web.exchange_code(other, "code", "state", issuer.url)
        with pytest.raises(AttemptMismatch):
            web.check_callback(other, "state", issuer.url)
    assert issuer.requests == []


def test_a_callback_with_an_error_is_checked_without_a_request(web, issuer, attempt):
    web.check_callback(attempt, "state", issuer.url)
    web.check_callback(attempt, "state", issuer.url + "/")
    assert issuer.requests == []


def test_empty_tokens_send_nothing(web, issuer):
    for call in (web.refresh, web.revoke):
        for empty in ("", None):
            with pytest.raises(InvalidArgument):
                call(empty)
    assert issuer.requests == []


@pytest.mark.parametrize(
    "stored",
    [
        {},
        None,
        ATTEMPT.to_dict() | {"nonce": ""},
        {"state": "state"},
        {k: v for k, v in ATTEMPT.to_dict().items() if k != "issuer"},
    ],
)
def test_a_broken_stored_attempt_is_refused(stored):
    with pytest.raises(InvalidArgument):
        LoginAttempt.from_dict(stored)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"iss": "https://evil.example.com"}, "wrong_issuer"),
        ({"aud": PROJECT}, "wrong_audience"),
        ({"aud": [CLIENT_ID]}, "wrong_audience"),
        ({"exp": 1}, "expired"),
        ({"nonce": "other"}, "wrong_nonce"),
        ({"nonce": "nonc\u00e9"}, "wrong_nonce"),
        ({"sub": ""}, "no_subject"),
    ],
)
def test_a_wrong_id_token(web, issuer, changes, reason):
    issuer.id_changes = changes
    with pytest.raises(IdTokenInvalid) as refused:
        sign_in(web, issuer)
    assert refused.value.reason == reason


def test_an_access_token_in_place_of_the_id_token(web, issuer):
    issuer.id_typ = "at+jwt"
    with pytest.raises(IdTokenInvalid) as refused:
        sign_in(web, issuer)
    assert refused.value.reason == "wrong_typ"


def test_tokens_signed_with_a_key_that_is_not_published(web, issuer):
    issuer.kid = "key-2"
    with pytest.raises(IdTokenInvalid) as refused:
        sign_in(web, issuer)
    assert refused.value.reason == "signature"


def test_an_answer_without_an_id_token(web, issuer):
    body = {"access_token": "a", "token_type": "Bearer", "expires_in": 1}
    issuer.answers[TOKEN] = Answer(200, json.dumps(body))
    with pytest.raises(MissingIdToken):
        sign_in(web, issuer)


WRONG_ACCESS_TOKENS = [
    ({"iss": "https://evil.example.com"}, "wrong_issuer"),
    ({"aud": CLIENT_ID}, "wrong_audience"),
    ({"aud": [PROJECT]}, "wrong_audience"),
    ({"exp": 1}, "expired"),
    ({"exp": None}, "expired"),
    ({"exp": "9999999999"}, "expired"),
    ({"jti": None}, "malformed_claims"),
    ({"roles": "admin"}, "malformed_claims"),
    ({"client_id": "other"}, "wrong_client"),
]


@pytest.mark.parametrize(("changes", "reason"), [*WRONG_ACCESS_TOKENS, ({"sub": "2"}, "wrong_subject")])
def test_a_wrong_access_token(web, issuer, changes, reason):
    issuer.access_changes = changes
    with pytest.raises(VerifyError) as refused:
        sign_in(web, issuer)
    assert refused.value.reason == reason


@pytest.mark.parametrize(("changes", "reason"), WRONG_ACCESS_TOKENS)
def test_a_wrong_access_token_after_a_refresh(web, issuer, changes, reason):
    tokens = sign_in(web, issuer)
    issuer.access_changes = changes
    with pytest.raises(VerifyError) as refused:
        web.refresh(tokens.refresh_token)
    assert refused.value.reason == reason


def test_a_refresh_without_a_new_refresh_token(web, issuer):
    tokens = sign_in(web, issuer)
    body = {"access_token": tokens.access_token, "token_type": "Bearer", "expires_in": 900}
    issuer.answers[TOKEN] = Answer(200, json.dumps(body))
    with pytest.raises(UnexpectedAnswer):
        web.refresh(tokens.refresh_token)


def test_a_refresh_that_gives_the_old_refresh_token_back(web, issuer):
    tokens = sign_in(web, issuer)
    issuer.same_refresh_token = True
    with pytest.raises(UnexpectedAnswer):
        web.refresh(tokens.refresh_token)


def test_keys_that_fail_after_the_request_say_that_it_was_sent(web, issuer):
    tokens = sign_in(web, issuer)
    issuer.kid = "key-2"
    issuer.answers["/oauth/v2/keys"] = Answer(503)
    with pytest.raises(Unavailable) as refused:
        web.refresh(tokens.refresh_token)
    assert refused.value.request_sent


def rotate(issuer):
    issuer.published.append(jwk(private_key(), "key-2"))
    issuer.kid = "key-2"


def test_a_slow_key_endpoint_after_a_rotation_costs_no_refresh_token(web, issuer, monkeypatch):
    monkeypatch.setattr("centarisone.core.jwks._WAIT_WHILE_FRESH_SECS", 0.2)
    refresh_tokens = [sign_in(web, issuer).refresh_token for _ in range(2)]
    rotate(issuer)
    answer = issuer._answer

    def slow(request):
        if request.path == KEYS:
            time.sleep(0.6)
        return answer(request)

    monkeypatch.setattr(issuer, "_answer", slow)
    with ThreadPoolExecutor(2) as pool:
        assert [t.access_claims.sub for t in pool.map(web.refresh, refresh_tokens)] == [PERSON] * 2


@pytest.mark.parametrize("call", ["exchange_code", "refresh", "client_credentials"])
def test_a_rotation_during_the_pause_costs_no_code(web, issuer, call):
    tokens = sign_in(web, issuer)
    issuer.kid = "never-published"
    with pytest.raises(VerifyError):
        web.client_credentials()
    fetches = len(issuer.sent_to(KEYS))
    rotate(issuer)
    {
        "exchange_code": lambda: sign_in(web, issuer),
        "refresh": lambda: web.refresh(tokens.refresh_token),
        "client_credentials": web.client_credentials,
    }[call]()
    assert len(issuer.sent_to(KEYS)) == fetches + 1


def test_a_used_code_and_a_used_refresh_token(web, issuer):
    attempt = web.begin_login()
    callback = issuer.authorize(attempt.authorize_url)
    tokens = web.exchange_code(attempt, **callback)
    with pytest.raises(InvalidGrant):
        web.exchange_code(attempt, **callback)
    web.refresh(tokens.refresh_token)
    with pytest.raises(InvalidGrant):
        web.refresh(tokens.refresh_token)


def test_a_wrong_secret(issuer, settings):
    web = WebClient(**settings | {"client_secret": "wrong"})
    for call in (web.client_credentials, lambda: web.revoke("rt")):
        with pytest.raises(InvalidClient):
            call()


FAILURES = {
    "500": (Answer(500, '{"error": "invalid_grant"}'), Unavailable),
    "503": (Answer(503), Unavailable),
    "429": (Answer(429), Unavailable),
    "dropped": (Answer(how="drop"), Unavailable),
    "cut_off": (Answer(200, "{", {"Content-Length": "100"}), Unavailable),
    "redirect": (Answer(307, "", {"Location": "/elsewhere"}), UnexpectedAnswer),
    "see_other": (Answer(303, "", {"Location": "/elsewhere"}), UnexpectedAnswer),
    "too_large": (Answer(200, "x" * (1024 * 1024 + 1)), UnexpectedAnswer),
}


@pytest.mark.parametrize("failure", FAILURES)
@pytest.mark.parametrize("call", ["exchange_code", "refresh", "revoke", "client_credentials"])
def test_every_credential_is_sent_exactly_once(web, issuer, attempt, call, failure):
    answer, expected = FAILURES[failure]
    path = REVOKE if call == "revoke" else TOKEN
    issuer.answers[path] = answer
    calls = {
        "exchange_code": lambda: web.exchange_code(attempt, "code", "state", issuer.url),
        "refresh": lambda: web.refresh("rt"),
        "revoke": lambda: web.revoke("rt"),
        "client_credentials": web.client_credentials,
    }
    with pytest.raises(expected) as refused:
        calls[call]()
    assert getattr(refused.value, "request_sent", True)
    assert len(issuer.sent_to(path)) == 1
    assert issuer.sent_to("/elsewhere") == []


def test_nothing_listens(settings):
    web = WebClient(**settings | {"issuer_url": "http://127.0.0.1:1"})
    with pytest.raises(Unavailable) as refused:
        web.begin_login()
    assert refused.value.status is None
    assert not refused.value.request_sent


DISCOVERY, KEYS = "/.well-known/openid-configuration", "/oauth/v2/keys"
ELSEWHERE = Answer(302, "", {"Location": "/elsewhere"})


@pytest.mark.parametrize(
    ("path", "answer", "expected"),
    [
        (DISCOVERY, Answer(503), FetchUnavailable),
        (DISCOVERY, ELSEWHERE, FetchUnavailable),
        (DISCOVERY, Answer(404), FetchUnavailable),
        (DISCOVERY, Answer(200, "{}"), DiscoveryError),
        (DISCOVERY, Answer(how="drop"), Unavailable),
        (KEYS, Answer(503), FetchUnavailable),
        (KEYS, ELSEWHERE, FetchUnavailable),
        (KEYS, Answer(404), FetchUnavailable),
        (KEYS, Answer(200, "{}"), Unavailable),
        (KEYS, Answer(how="drop"), Unavailable),
    ],
)
def test_a_code_is_not_spent_while_the_keys_cannot_be_had(
    web, issuer, attempt, path, answer, expected, monkeypatch
):
    issuer.answers[path] = answer
    with pytest.raises(expected) as refused:
        web.exchange_code(attempt, "code", "state", issuer.url)
    assert type(refused.value) is expected
    if isinstance(refused.value, Unavailable):
        assert not refused.value.request_sent
    assert issuer.token_requests() == []
    assert issuer.sent_to("/elsewhere") == []

    del issuer.answers[path]
    monkeypatch.setattr("centarisone.core.jwks._FAILURE_SHARED_SECS", 0)
    with pytest.raises(InvalidGrant):
        web.exchange_code(attempt, "code", "state", issuer.url)


def test_discovery_of_another_issuer(web, issuer):
    other = "https://evil.example.com"
    issuer.document_changes = {k: v.replace(issuer.url, other) for k, v in issuer.document().items()}
    with pytest.raises(IssuerMismatchError):
        web.client_credentials()
    assert issuer.token_requests() == []


def test_a_token_endpoint_on_another_origin_gets_nothing(web, issuer):
    issuer.document_changes = {"token_endpoint": issuer.url.replace("127.0.0.1", "localhost") + TOKEN}
    with pytest.raises(DiscoveryError):
        web.client_credentials()
    assert issuer.token_requests() == []


def test_missing_optional_endpoints(web, issuer):
    issuer.document_changes = {"revocation_endpoint": None, "end_session_endpoint": None}
    with pytest.raises(MissingEndpoint):
        web.revoke("rt")
    with pytest.raises(MissingEndpoint):
        web.sign_out_url()


def test_the_issuer_may_be_configured_with_a_slash(issuer, settings):
    web = WebClient(**settings | {"issuer_url": issuer.url + "/"})
    assert sign_in(web, issuer).id_claims.iss == issuer.url


def test_a_new_signing_key_is_found(web, issuer):
    sign_in(web, issuer)
    issuer.kid = "key-2"
    issuer.published.append(issuer.published[0] | {"kid": "key-2"})
    sign_in(web, issuer)
    assert len(issuer.sent_to("/oauth/v2/keys")) == 2


def test_a_token_of_another_key_under_a_known_kid(web, issuer, monkeypatch):
    sign = issuer.sign
    monkeypatch.setattr(issuer, "sign", lambda claims, typ: sign(claims, typ, private_key("other")))
    with pytest.raises(IdTokenInvalid) as refused:
        sign_in(web, issuer)
    assert refused.value.reason == "signature"


def test_an_application_can_bring_its_own_transport(issuer, settings):
    from centarisone.core import HttpTransport

    seen = []
    transport = HttpTransport()

    def get(url):
        seen.append(url)
        return transport.get(url)

    def post_form(url, form, authorization):
        seen.append(url)
        return transport.post_form(url, form, authorization)

    web = WebClient(**settings, http_get=get, http_post_form=post_form)
    sign_in(web, issuer)
    assert len(seen) == len(issuer.requests) == 3


def test_any_failure_of_an_own_transport_is_unavailable(issuer, settings):
    def post_form(url, form, authorization):
        raise RuntimeError(f"{form} {authorization}")

    web = WebClient(**settings, http_post_form=post_form)
    with pytest.raises(Unavailable) as refused:
        web.refresh("rt-secret")
    assert "rt-secret" not in str(refused.value)
    assert refused.value.__context__ is refused.value.__cause__ is None

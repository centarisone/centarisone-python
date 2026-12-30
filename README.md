# CentarisOne Python SDK

Sign-in, token checks and permission checks for CentarisOne, in one package. In development, not published yet.

| Import | For |
| --- | --- |
| `centarisone.web` | A web application or a service that keeps a client secret |
| `centarisone.pkce` | A program on the person's own machine. It takes no secret |
| `centarisone.verify` | An API that checks access tokens and permissions |
| `centarisone.core` | Discovery, keys, signatures and the HTTP transport under the others |

Python 3.11 or later. The only dependency is `pyjwt[crypto]`. Install it from a commit:

```bash
uv add "centarisone @ git+https://github.com/centarisone/centarisone-python@<commit>"
```

Coming from `centarisone-core`, `centarisone-verify` or `centarisone-pkce`: remove those three first, because this package puts files in the same place. The imports stay the same.

## Web application

```python
import os
import secrets

from centarisone.web import LoginAttempt, WebClient

# Make one and share it. It makes no request until it is used.
client = WebClient(
    issuer_url="https://auth.example.com",
    client_id=os.environ["CENTARISONE_CLIENT_ID"],
    client_secret=os.environ["CENTARISONE_CLIENT_SECRET"],
    redirect_uri="https://app.example.com/callback",
    project_number="1234567890123456",
)

# Start: keep the attempt on the server, and tie it to this browser with a cookie.
attempt = client.begin_login(organization_number="2000000000000001")
attempt_id = secrets.token_urlsafe(32)
attempts.put(attempt_id, attempt.to_dict(), seconds=600)
response.set_cookie("sign_in", attempt_id, max_age=600, httponly=True, secure=True, samesite="lax")
redirect(attempt.authorize_url)

# Callback, with or without `error`
attempt_id = request.cookies.get("sign_in")
stored = attempts.get(attempt_id) if attempt_id else None
if stored is None:
    abort(400)  # a link from somebody else, or an attempt that is over
attempt = LoginAttempt.from_dict(stored)
client.check_callback(attempt, query.get("state"), query.get("iss"))
# One step that reads and deletes, and fails when it is gone: a callback can arrive twice.
attempt = LoginAttempt.from_dict(attempts.take(attempt_id))
if "error" in query:
    show("The sign-in did not work")
else:
    tokens = client.exchange_code(attempt, query.get("code", ""), query["state"], query["iss"])
    session.new_id()
    session["sub"] = tokens.id_claims.sub

# Later
newer = client.refresh(tokens.refresh_token)  # store newer.refresh_token before anything else
client.revoke(newer.refresh_token)
redirect(client.sign_out_url(id_token=tokens.id_token, return_to="https://app.example.com/bye"))
```

`attempts`, `session`, `query`, `request`, `response`, `redirect`, `abort` and `show` stand for what your application and its framework have.

What your application must do:

- Tie the attempt to the browser that started, with a cookie that is `HttpOnly`, `Secure` and `SameSite=Lax`. Without it, somebody can finish their own sign-in in another person's browser. The attempt holds secrets: keep it on the server, or in a cookie that is encrypted. A cookie that is only signed can be read.
- Use each attempt once. When the callback has `error` in place of `code`, run `check_callback` first. Until it passes, ignore the callback and keep the attempt.
- Take the attempt out of its store in one step, after `check_callback` and before `exchange_code`. A callback that the browser sends twice then finds no attempt. Sending its code a second time would end the sign-in. A cookie alone cannot do this, so keep at least a mark on the server that the attempt was used.
- Give the session a new ID after the sign-in.
- Store the tokens on the server. The SDK stores nothing and sets no cookie.
- Let one refresh run at a time for each sign-in, also across processes. Using a refresh token twice ends the whole sign-in. Store the new one first.
- When `exchange_code` or `refresh` fails with `Unavailable`, look at `request_sent`. `False`: the code or token did not go out, so try again. For `exchange_code`, call it again with the attempt you still hold, or put the attempt back in the store. `True`: it may be used up, and a second use ends the whole sign-in, so the person signs in again. Every other `CoreError` comes before the request.
- Compare `newer.access_claims.sub` with the person who is signed in.

Before a sign-in and a sign-out, `client.is_available()` asks CentarisOne whether it answers, for at most 3 seconds, so that you can show a message of your own when it is down. It does not say that CentarisOne ended a session. If people share a computer, decide if a sign-out must also work while CentarisOne is down: it then ends your session, and the next sign-in can go through without a question. Each call can send a request and hold a worker for 3 seconds, so give an open route that calls it a rate limit.

## Service

A job or an API that signs nobody in uses the service account of its own application. It needs no redirect address.

```python
import os

from centarisone.web import ServiceClient

service = ServiceClient(
    issuer_url="https://auth.example.com",
    client_id=os.environ["CENTARISONE_CLIENT_ID"],
    client_secret=os.environ["CENTARISONE_CLIENT_SECRET"],
    project_number="1234567890123456",
)
token = service.client_credentials()
headers = {"Authorization": f"Bearer {token.access_token}"}
```

The SDK keeps no token, and there is no refresh token: ask again before `token.access_claims.exp`, in seconds since 1970. A `WebClient` has `client_credentials()` too.

## Desktop program

```python
from centarisone.pkce import PkceClient

client = PkceClient("https://auth.example.com", "client-id")
attempt = client.begin_login("http://127.0.0.1:53124/callback")
# Open attempt.authorize_url in the browser, and read the callback on that port.
tokens = client.exchange_code(attempt, code, state, iss)
```

The callback always has `iss`. When it has `error` in place of `code`, run `client.check_callback(attempt, state, iss)` before you act on it.

Your program listens on `127.0.0.1` or `::1` itself, and keeps the tokens in the key store of the operating system. Only the ID token is checked here. The access token is for the API to check.

## API

```python
from centarisone.core import CoreError, HttpTransport, Unavailable
from centarisone.verify import (
    Forbidden,
    Resource,
    Unauthorized,
    Unexpected,
    Verifier,
    VerifyError,
    check_permission,
)

verifier = Verifier("https://auth.example.com", "1234567890123456")

try:
    claims = verifier.verify_access_token(token)
except VerifyError:
    answer(401)
except CoreError:
    answer(503)  # the keys cannot be had, which says nothing about the token

try:
    decision = check_permission(
        HttpTransport().post_json_bearer,
        "https://auth.example.com",
        token,
        "stock.read",
        Resource("stock", "42", {"outlet": "north"}),  # may be left out
    )
except Unauthorized:
    answer(401)
except Forbidden:
    answer(403)  # no organization selected, or access to it has ended
except (Unavailable, Unexpected):
    answer(503)
if not decision.allowed:
    answer(403)
```

`if decision:` raises a `TypeError`, so that a denial cannot pass for a yes. When `check_permission` raises, there is no decision, so `answer` must end the request. `Unavailable` means that there was no answer. `Unexpected` is any other answer, also 429 and 5xx; its `status` says which.

`claims.roles` and `claims.permissions` hold the grants without a condition, for the organization in `claims.org_id`, as they were when the token was issued. They never show a deny policy or a grant with a condition: a permission that a policy takes away is still in the list. A project that uses either asks `check_permission`.

## Errors

Every one is a `CentarisoneError`, so a callback handler can catch that one class. `SignInError` is narrower: it does not cover `VerifyError`, `Unavailable` or `InvalidArgument`. None holds a secret, a code, a token or the body of an answer.

| Error | Meaning |
| --- | --- |
| `AttemptMismatch`, `StateMismatch`, `CallbackIssuerMismatch` | The callback is not of this attempt, or the attempt is not of this client. No request was made |
| `IdTokenInvalid`, `VerifyError` | The ID token or the access token was refused. `reason` says why |
| `InvalidGrant` | The person signs in again |
| `InvalidClient` | The `client_id` or the secret is wrong |
| `Unauthorized`, `Forbidden`, `Unexpected` | Only from `check_permission`: it answered 401, 403, or anything else that is not a decision |
| `Unavailable` | No connection, 429, 5xx, or no usable keys. For discovery and the keys, any answer but 2xx. Not for an answer of `check_permission`. `request_sent` says whether the code or refresh token went out |
| `UnexpectedAnswer` | Any other answer |
| `InvalidArgument` | A setting or an argument is wrong. No request was made. Also a `ValueError` |
| Another `CoreError` | The discovery document is not usable |

## HTTP

The default transport gives up after 10 seconds, reads at most 1 MiB, follows no redirect and never retries. The 10 seconds cover connecting, TLS and the answer. A DNS lookup cannot be stopped, so a slow one can take longer. The proxy settings of the environment (`HTTPS_PROXY` and others) are ignored.

To use your own, for example for a proxy, give `http_get(url)` and `http_post_form(url, form, authorization)`, which return the status and the body as text. `PkceClient` calls `http_post_form(url, form)` without the third argument. Your transport must have a time limit for the whole call and a size limit, must not follow a redirect and must not retry: codes and refresh tokens work once. Whatever it raises becomes `Unavailable`, with `request_sent` true for the request that carries the code or token.

### Servers that fork

Make the clients in each worker process, or fork before you use one. A child process that is forked while a client works can inherit a lock that nobody opens.

### Async code

The clients are safe to share between threads, and the calls block, so run them in a thread. Refresh and store in one shielded task:

```python
running = set()


async def refresh_and_store(refresh_token):
    async def work():
        newer = await asyncio.to_thread(client.refresh, refresh_token)
        await store(newer)
        return newer

    task = asyncio.create_task(work())
    running.add(task)  # the event loop alone does not keep a task alive
    task.add_done_callback(running.discard)
    return await asyncio.shield(task)
```

A browser that disconnects cancels the request, but not the thread. With a bare `await asyncio.to_thread(client.refresh, ...)` the old token is then used up and the new one is lost.

## Development

`make check` runs the checks. The behavior is decided in [`contract/auth/`](contract/auth/README.md), a copy of `auth/` in the `openapi` repository. How to make a change is in [CONTRIBUTING.md](CONTRIBUTING.md), and what must hold in [CONSTRAINTS.md](CONSTRAINTS.md).

# CentarisOne Python SDK

Official Python SDK for CentarisOne. It signs people in, gets tokens for a service account, checks access tokens and asks for permission decisions. It has no client for the management API.

Status: in development. No version is released yet.

Docs: [Contributing](CONTRIBUTING.md) · [Constraints](CONSTRAINTS.md) · [Contract](contract/auth/README.md)

| Import | For |
| --- | --- |
| `centarisone.web` | A web application or a service that keeps a client secret |
| `centarisone.pkce` | A program on the person's own machine, without a secret |
| `centarisone.verify` | An API that checks access tokens and permissions |
| `centarisone.core` | Discovery, keys, signatures and the HTTP transport under the others |

## Requirements

- Python 3.11 or later.
- Runtime dependency: `pyjwt[crypto]>=2.12`.
- A CentarisOne application with its client ID, client secret, callback address and project number.

## Install

Before the first release, install a commit from GitHub with `uv`:

```bash
uv add "centarisone @ git+https://github.com/centarisone/centarisone-python@<commit>"
```

After the first release, install the package from PyPI:

```bash
uv add centarisone
```

If you migrate from `centarisone-core`, `centarisone-verify` or `centarisone-pkce`, remove those three packages first. The imports stay the same.

## Web application

For an application with a server that keeps a client secret. Every example below is complete Python code.

```python
import os
import secrets
import threading
from dataclasses import dataclass
from typing import Any

from centarisone.core import Unavailable
from centarisone.web import InvalidClient, LoginAttempt, WebClient


@dataclass
class Session:
    sub: str
    access_token: str
    refresh_token: str
    id_token: str


# Replace these dictionaries with a shared store such as a database or Redis.
attempts: dict[str, dict[str, Any]] = {}
sessions: dict[str, Session] = {}
store_lock = threading.Lock()

# Make one client and share it. It sends no request until you use it.
client = WebClient(
    issuer_url=os.environ["CENTARISONE_ISSUER"],
    client_id=os.environ["CENTARISONE_CLIENT_ID"],
    client_secret=os.environ["CENTARISONE_CLIENT_SECRET"],
    redirect_uri="https://app.example.com/callback",
    project_number=os.environ["CENTARISONE_PROJECT_NUMBER"],
)


def start_login() -> tuple[str, str]:
    if not client.is_available():
        raise RuntimeError("CentarisOne is unavailable.")
    attempt = client.begin_login(organization_number="2000000000000001")
    attempt_id = secrets.token_urlsafe(32)
    with store_lock:
        attempts[attempt_id] = attempt.to_dict()
    # Set attempt_id in an HttpOnly, Secure, SameSite=Lax cookie, then redirect to authorize_url.
    return attempt_id, attempt.authorize_url


def handle_callback(attempt_id: str | None, query: dict[str, str]) -> str:
    with store_lock:
        stored = attempts.get(attempt_id) if attempt_id else None
    if stored is None:
        raise ValueError("Missing or expired sign-in attempt.")

    attempt = LoginAttempt.from_dict(stored)
    client.check_callback(attempt, query.get("state"), query.get("iss"))

    # Take the attempt out in one atomic step before exchanging the code.
    with store_lock:
        taken = attempts.pop(attempt_id, None) if attempt_id else None
    if taken is None:
        raise ValueError("Sign-in attempt was already used.")
    if "error" in query:
        raise RuntimeError(f"Sign-in was refused: {query['error']}")

    tokens = client.exchange_code(
        LoginAttempt.from_dict(taken),
        query.get("code", ""),
        query.get("state"),
        query.get("iss"),
    )
    session_id = secrets.token_urlsafe(32)
    with store_lock:
        sessions[session_id] = Session(
            sub=tokens.id_claims.sub,
            access_token=tokens.access_token,
            refresh_token=tokens.refresh_token or "",
            id_token=tokens.id_token,
        )
    return session_id


def renew_session(session_id: str) -> Session | None:
    with store_lock:
        current = sessions.get(session_id)
    if current is None:
        return None
    # Run one refresh at a time per sign-in across all workers.
    try:
        newer = client.refresh(current.refresh_token)
    except InvalidClient:
        raise
    except Unavailable as err:
        if not err.request_sent:
            raise
        with store_lock:
            sessions.pop(session_id, None)
        return None
    if newer.access_claims.sub != current.sub:
        raise RuntimeError("Token belongs to another person.")
    updated = Session(
        sub=current.sub,
        access_token=newer.access_token,
        refresh_token=newer.refresh_token,
        id_token=current.id_token,
    )
    with store_lock:
        if session_id not in sessions:
            return None
        sessions[session_id] = updated
    return updated


def sign_out(session_id: str) -> str:
    if not client.is_available():
        raise RuntimeError("CentarisOne is unavailable. You are still signed in.")
    with store_lock:
        current = sessions.pop(session_id, None)
    if current and current.refresh_token:
        client.revoke(current.refresh_token)
    return client.sign_out_url(
        id_token=current.id_token if current else None,
        return_to="https://app.example.com/bye",
    )
```

What your application must do, because the SDK stores nothing and sets no cookie:

- Tie the attempt to the browser that started with an `HttpOnly`, `Secure`, `SameSite=Lax` cookie. Never look up an attempt by `state` alone.
- Run `check_callback` before acting on a callback with `error`. If it fails, ignore the callback and keep the attempt.
- Take the attempt out of its store in one atomic step after `check_callback` and before `exchange_code`.
- Give the session a new ID after the sign-in, and store tokens on the server.
- Run one `refresh` at a time for each sign-in across processes, store the new refresh token first, and compare `newer.access_claims.sub` with the signed-in person.
- When `exchange_code` or `refresh` raises `Unavailable`, inspect `err.request_sent`. If `False`, nothing was used up and you can retry. If `True`, the person signs in again.
- Give an open route that calls `is_available()` a rate limit. Each call sends a request for at most 3 seconds.

## Service

A job or an API that signs nobody in uses the service account of its own application. It needs no redirect address.

```python
import os

from centarisone.web import ServiceClient

service = ServiceClient(
    issuer_url=os.environ["CENTARISONE_ISSUER"],
    client_id=os.environ["CENTARISONE_CLIENT_ID"],
    client_secret=os.environ["CENTARISONE_CLIENT_SECRET"],
    project_number=os.environ["CENTARISONE_PROJECT_NUMBER"],
)


def auth_headers() -> dict[str, str]:
    token = service.client_credentials()
    return {"Authorization": f"Bearer {token.access_token}"}
```

The SDK keeps no token and there is no refresh token. Ask again before `token.access_claims.exp`. `WebClient` has `client_credentials()` too.

## API

Check access tokens locally with `Verifier`, and call `check_permission` when your project uses conditions or policies.

```python
import os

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

issuer = os.environ["CENTARISONE_ISSUER"]
verifier = Verifier(issuer, os.environ["CENTARISONE_PROJECT_NUMBER"])
transport = HttpTransport()


def authorize_stock_update(bearer_token: str) -> tuple[int, str]:
    try:
        claims = verifier.verify_access_token(bearer_token)
    except VerifyError:
        return 401, "Invalid access token."
    except CoreError:
        return 503, "Cannot verify token now."

    try:
        decision = check_permission(
            transport.post_json_bearer,
            issuer,
            bearer_token,
            "stock.update",
            Resource("stock", "42", {"outlet": "north"}),
        )
    except Unauthorized:
        return 401, "Invalid access token."
    except Forbidden:
        return 403, "Organization access refused."
    except (Unavailable, Unexpected):
        return 503, "Permission check unavailable."

    if not decision.allowed:
        return 403, "Permission denied."
    return 200, claims.sub
```

`bool(decision)` raises `TypeError`, so a denial cannot pass as truthy. `claims.roles` and `claims.permissions` hold unconditional grants for `claims.org_id` at token issue time and do not reflect deny policies or conditional grants.

## Desktop application

No client secret. The browser returns to `127.0.0.1` or `[::1]`, never to `localhost`.

```python
import os

from centarisone.pkce import PkceClient, TokenSet

desktop = PkceClient(os.environ["CENTARISONE_ISSUER"], os.environ["CENTARISONE_CLIENT_ID"])


def start_desktop_login(port: int) -> tuple[str, object]:
    attempt = desktop.begin_login(f"http://127.0.0.1:{port}/callback")
    return attempt.authorize_url, attempt


def finish_desktop_login(attempt: object, code: str, state: str, iss: str) -> TokenSet:
    from centarisone.pkce import LoginAttempt

    assert isinstance(attempt, LoginAttempt)
    desktop.check_callback(attempt, state, iss)
    return desktop.exchange_code(attempt, code, state, iss)
```

Your program listens on `127.0.0.1` or `[::1]` and keeps tokens in the operating system credential store. Only the ID token is checked; the access token is checked by the API.

## Errors

Every error is a `CentarisoneError`. `SignInError` covers sign-in failures except `VerifyError`, `Unavailable` and `InvalidArgument`. No error holds a secret, code, token or response body.

| Error | Meaning |
| --- | --- |
| `AttemptMismatch`, `StateMismatch`, `CallbackIssuerMismatch` | The callback does not match the attempt or client. No request was sent. |
| `IdTokenInvalid`, `VerifyError` | The ID token or access token was refused. `reason` says why. |
| `InvalidGrant` | The code or refresh token no longer works. The person signs in again. |
| `InvalidClient` | The client ID or client secret is wrong. |
| `Unauthorized`, `Forbidden`, `Unexpected` | From `check_permission`: HTTP 401, HTTP 403, or any non-decision answer. |
| `Unavailable` | No connection, 429, 5xx, or no usable keys. `request_sent` says whether the code or refresh token went out. |
| `UnexpectedAnswer` | Any other answer outside the contract. |
| `InvalidArgument` | A wrong setting or argument. No request was sent. Subclass of `ValueError`. |
| Another `CoreError` | The discovery document is not usable. |

## HTTP

The default transport stops after 10 seconds, reads at most 1 MiB, follows no redirect, never retries and ignores `HTTP_PROXY` and `HTTPS_PROXY`. DNS lookup cannot be interrupted in Python's standard library.

To bring your own transport, pass `http_get(url)` and `http_post_form(url, form, authorization)` returning `(status, body_text)`. Your transport must enforce a time limit and size limit, follow no redirect and never retry.

### Servers that fork

Create clients inside each worker process, or fork before using a client.

### Async code

Clients are thread-safe and blocking. Run calls in a thread, and shield refresh plus storage together so client disconnects do not lose a rotated refresh token:

```python
import asyncio
from collections.abc import Awaitable, Callable

from centarisone.web import RefreshedTokens, WebClient

running: set[asyncio.Task[RefreshedTokens]] = set()


async def refresh_and_store(
    client: WebClient,
    refresh_token: str,
    store: Callable[[RefreshedTokens], Awaitable[None]],
) -> RefreshedTokens:
    async def work() -> RefreshedTokens:
        newer = await asyncio.to_thread(client.refresh, refresh_token)
        await store(newer)
        return newer

    task = asyncio.create_task(work())
    running.add(task)
    task.add_done_callback(running.discard)
    return await asyncio.shield(task)
```

## Checks

```bash
make check
```

`make check` runs `uv sync --locked`, `ruff format --check .`, `ruff check .` and `pytest`. See [CONTRIBUTING.md](CONTRIBUTING.md) and [CONSTRAINTS.md](CONSTRAINTS.md).

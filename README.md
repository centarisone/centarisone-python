# CentarisOne Python SDK

Official Python SDK for CentarisOne. It signs people in, gets tokens for a service account, checks access tokens and asks for permission decisions. It has no client for the management API.

Docs: [Contributing](https://github.com/centarisone/centarisone-python/blob/main/CONTRIBUTING.md) · [Constraints](https://github.com/centarisone/centarisone-python/blob/main/CONSTRAINTS.md) · [Contract](https://github.com/centarisone/centarisone-python/blob/main/contract/auth/README.md)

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

The package is [`centarisone` on PyPI](https://pypi.org/project/centarisone/). Install it with `uv`:

```bash
uv add centarisone
```

Or with `pip`, in a virtual environment:

```bash
python -m pip install centarisone
```

Before 1.0, a minor version can change the API. To stay on one minor version, install `"centarisone~=0.1.0"`.

To install an unreleased commit from GitHub:

```bash
uv add "centarisone @ git+https://github.com/centarisone/centarisone-python@<commit>"
```

If you migrate from `centarisone-core`, `centarisone-verify` or `centarisone-pkce`, remove those three packages first. The imports stay the same.

## Web application

For an application with a server that keeps a client secret. Every example below is complete Python code.

```python
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from centarisone.core import CoreError
from centarisone.web import CentarisoneError, InvalidClient, LoginAttempt, Unavailable, WebClient

ATTEMPT_TTL = 600.0
MAX_ATTEMPTS = 1000
RENEW_BEFORE = 30.0


@dataclass
class Session:
    sub: str
    access_token: str
    refresh_token: str
    id_token: str
    expires_at: float


@dataclass
class _SessionEntry:
    session: Session
    lock: threading.Lock = field(default_factory=threading.Lock)


# Replace these dictionaries with a shared store such as a database or Redis.
attempts: dict[str, tuple[dict[str, Any], float]] = {}
sessions: dict[str, _SessionEntry] = {}
store_lock = threading.Lock()

# Make one client and share it. It sends no request until you use it.
client = WebClient(
    issuer_url=os.environ["CENTARISONE_ISSUER"],
    client_id=os.environ["CENTARISONE_CLIENT_ID"],
    client_secret=os.environ["CENTARISONE_CLIENT_SECRET"],
    redirect_uri="https://app.example.com/callback",
    project_number=os.environ["CENTARISONE_PROJECT_NUMBER"],
)


def _put_attempt(attempt_id: str, data: dict[str, Any], expires_at: float) -> bool:
    now = time.time()
    with store_lock:
        for key in [k for k, (_, exp) in attempts.items() if exp <= now]:
            del attempts[key]
        if attempt_id not in attempts and len(attempts) >= MAX_ATTEMPTS:
            return False
        attempts[attempt_id] = (data, expires_at)
        return True


def start_login() -> tuple[str, str]:
    if not client.is_available():
        raise RuntimeError("CentarisOne is unavailable.")
    attempt = client.begin_login()
    attempt_id = secrets.token_urlsafe(32)
    if not _put_attempt(attempt_id, attempt.to_dict(), time.time() + ATTEMPT_TTL):
        raise RuntimeError("Too many pending sign-ins.")
    # Set attempt_id in an HttpOnly, Secure, SameSite=Lax cookie, then redirect to authorize_url.
    return attempt_id, attempt.authorize_url


def end_session(session_id: str) -> None:
    with store_lock:
        entry = sessions.pop(session_id, None)
    if entry and entry.session.refresh_token:
        try:
            client.revoke(entry.session.refresh_token)
        except CentarisoneError:
            logging.warning("refresh token was not revoked", exc_info=True)


def handle_callback(
    attempt_id: str | None,
    query: dict[str, str],
    previous_session_id: str | None = None,
) -> str:
    now = time.time()
    with store_lock:
        item = attempts.get(attempt_id) if attempt_id else None
        if item is not None and item[1] <= now and attempt_id:
            attempts.pop(attempt_id, None)
            item = None
    if item is None:
        raise ValueError("Missing or expired sign-in attempt.")

    stored, _ = item
    attempt = LoginAttempt.from_dict(stored)
    client.check_callback(attempt, query.get("state"), query.get("iss"))

    with store_lock:
        taken = attempts.pop(attempt_id, None) if attempt_id else None
    if taken is None or taken[1] <= time.time():
        raise ValueError("Sign-in attempt was already used.")
    if "error" in query:
        raise RuntimeError(f"Sign-in was refused: {query['error']}")
    if previous_session_id:
        end_session(previous_session_id)

    try:
        tokens = client.exchange_code(
            LoginAttempt.from_dict(taken[0]),
            query.get("code", ""),
            query.get("state"),
            query.get("iss"),
        )
    except Unavailable as err:
        if not err.request_sent and attempt_id and taken[1] > time.time():
            _put_attempt(attempt_id, taken[0], taken[1])
        raise

    session_id = secrets.token_urlsafe(32)
    with store_lock:
        sessions[session_id] = _SessionEntry(
            Session(
                sub=tokens.id_claims.sub,
                access_token=tokens.access_token,
                refresh_token=tokens.refresh_token or "",
                id_token=tokens.id_token,
                expires_at=float(tokens.access_claims.exp),
            )
        )
    return session_id


def live_session(session_id: str) -> Session | None:
    with store_lock:
        entry = sessions.get(session_id)
        if entry is None:
            return None
        current = entry.session
    if current.expires_at > time.time() + RENEW_BEFORE:
        return current

    with entry.lock:
        with store_lock:
            if sessions.get(session_id) is not entry:
                return None
            current = entry.session
        if current.expires_at > time.time() + RENEW_BEFORE:
            return current
        try:
            newer = client.refresh(current.refresh_token)
        except InvalidClient:
            raise
        except Unavailable as err:
            if not err.request_sent:
                raise
            with store_lock:
                if sessions.get(session_id) is entry:
                    sessions.pop(session_id, None)
            return None
        except CoreError:
            raise
        except CentarisoneError:
            with store_lock:
                if sessions.get(session_id) is entry:
                    sessions.pop(session_id, None)
            return None
        if newer.access_claims.sub != current.sub:
            with store_lock:
                if sessions.get(session_id) is entry:
                    sessions.pop(session_id, None)
            return None
        updated = Session(
            sub=current.sub,
            access_token=newer.access_token,
            refresh_token=newer.refresh_token,
            id_token=current.id_token,
            expires_at=float(newer.access_claims.exp),
        )
        with store_lock:
            if sessions.get(session_id) is not entry:
                return None
            entry.session = updated
        return updated


def sign_out(session_id: str) -> str:
    if not client.is_available():
        raise RuntimeError("CentarisOne is unavailable. You are still signed in.")
    with store_lock:
        entry = sessions.get(session_id)
        id_token = entry.session.id_token if entry else None
    url = client.sign_out_url(
        id_token=id_token,
        return_to="https://app.example.com/bye",
    )
    end_session(session_id)
    return url
```

The per-session lock works inside one process. With more than one server or worker process, use a lock in your shared store instead. Read the session again inside the lock, and update it only if it still exists. If CentarisOne is down, waiting renewals try one after another, and your application sets its own time limit.

If CentarisOne is down, do not clear the local session alone. On a shared computer, the session at CentarisOne stays open, so the next sign-in passes without a password.

What your application must do, because the SDK stores nothing and sets no cookie:

- Tie the attempt to the browser that started with an `HttpOnly`, `Secure`, `SameSite=Lax` cookie. Never look up an attempt by `state` alone.
- Never store the attempt in a cookie that is only signed, such as a default Flask session cookie. A signed cookie can be read by the browser, which exposes `code_verifier` and `nonce`. Store the attempt on the server, or encrypt the cookie.
- Run `check_callback` before acting on a callback with `error`. If it fails, ignore the callback and keep the attempt.
- Take the attempt out of its store in one atomic step after `check_callback` and before `exchange_code`.
- Give the session a new ID after the sign-in, and store tokens on the server.
- Run one `refresh` at a time for each sign-in across processes, store the new refresh token first, and compare `newer.access_claims.sub` with the signed-in person.
- When `exchange_code` or `refresh` raises `Unavailable`, inspect `err.request_sent`. If `False`, nothing was used up and you can retry. If `True`, the person signs in again.
- Give an open route that calls `is_available()` a rate limit. Each call sends a request for at most 3 seconds.
- Limit the login route for each address, because a full store refuses new sign-ins.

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
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from centarisone.core import CentarisoneError
from centarisone.pkce import PkceClient, TokenSet


def desktop_sign_in(
    desktop: PkceClient,
    open_url: Callable[[str], None],
    timeout: float = 120.0,
) -> TokenSet:
    done = threading.Event()
    lock = threading.Lock()
    used = False
    outcome: list[TokenSet | Exception] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            nonlocal used
            parts = urlsplit(self.path)
            params = {k: v[0] for k, v in parse_qs(parts.query).items()}
            try:
                if parts.path != "/callback":
                    raise ValueError("wrong path")
                desktop.check_callback(attempt, params.get("state"), params.get("iss"))
            except (CentarisoneError, ValueError):
                self.send_response(404)
                self.end_headers()
                return
            with lock:
                if used:
                    self.send_response(400)
                    self.end_headers()
                    return
                used = True
            if "error" in params:
                outcome.append(RuntimeError(f"Sign-in was refused: {params['error']}"))
                try:
                    self.send_response(403)
                    self.end_headers()
                finally:
                    done.set()
                return
            try:
                tokens = desktop.exchange_code(
                    attempt,
                    params.get("code", ""),
                    params.get("state"),
                    params.get("iss"),
                )
            except Exception as err:
                outcome.append(err)
                try:
                    self.send_response(502)
                    self.end_headers()
                finally:
                    done.set()
                return
            outcome.append(tokens)
            try:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"Signed in. You can close this window.")
            finally:
                done.set()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    attempt = desktop.begin_login(f"http://127.0.0.1:{port}/callback")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        open_url(attempt.authorize_url)
        if not done.wait(timeout):
            raise TimeoutError("Timed out waiting for sign-in callback.")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    result = outcome[0]
    if isinstance(result, Exception):
        raise result
    return result


if __name__ == "__main__":
    desktop = PkceClient(os.environ["CENTARISONE_ISSUER"], os.environ["CENTARISONE_CLIENT_ID"])
    tokens = desktop_sign_in(desktop, lambda url: print("Open in your browser:", url))
    print("Signed in as:", tokens.id_claims.sub if tokens.id_claims else "")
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

`make check` runs `uv sync --locked`, `ruff format --check .`, `ruff check .` and `pytest`. See [CONTRIBUTING.md](https://github.com/centarisone/centarisone-python/blob/main/CONTRIBUTING.md) and [CONSTRAINTS.md](https://github.com/centarisone/centarisone-python/blob/main/CONSTRAINTS.md).

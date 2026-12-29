# CentarisOne Python SDK

Sign-in, token checks and permission checks for CentarisOne, in one package. In development, not published yet.

| Import | For |
| --- | --- |
| `centarisone.web` | A web application that keeps a client secret |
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

from centarisone.web import InvalidGrant, LoginAttempt, SignInError, Unavailable, WebClient

# Make one and share it. It makes no request until it is used.
client = WebClient(
    issuer_url="https://auth.example.com",
    client_id=os.environ["CENTARISONE_CLIENT_ID"],
    client_secret=os.environ["CENTARISONE_CLIENT_SECRET"],
    redirect_uri="https://app.example.com/callback",
    project_number="1234567890123456",
)

# Start: keep the attempt, then send the browser to its address.
attempt = client.begin_login(organization_number="2000000000000001")
session["attempt"] = attempt.to_dict()
redirect(attempt.authorize_url)

# Callback: take the attempt out, so that it is used once.
attempt = LoginAttempt.from_dict(session.pop("attempt"))
tokens = client.exchange_code(attempt, query["code"], query["state"], query.get("iss"))
tokens.id_claims.sub  # who signed in

# Later
newer = client.refresh(tokens.refresh_token)  # store newer.refresh_token before anything else
client.revoke(newer.refresh_token)
redirect(client.sign_out_url(id_token=tokens.id_token, return_to="https://app.example.com/bye"))

# The application's own service account
client.client_credentials().access_token
```

`session`, `query` and `redirect` stand for what your web framework has.

What your application must do:

- Keep the attempt between the start and the callback, bound to that browser. It holds secrets: use a session on the server, or a cookie that is encrypted, `HttpOnly` and `Secure`. A cookie that is only signed can be read.
- Use each attempt once. When the callback has `error` in place of `code`, drop the attempt and show a message.
- Store the tokens on the server. The SDK stores nothing and sets no cookie.
- Let one refresh run at a time for each sign-in, also across processes. Using a refresh token twice ends the whole sign-in. Store the new one first.
- When a refresh fails with `Unavailable`, do not send the same token again: it may be used up, and a second use ends the whole sign-in. Ask the person to sign in again.
- Compare `newer.access_claims.sub` with the person who is signed in.

## Desktop program

```python
from centarisone.pkce import PkceClient

client = PkceClient("https://auth.example.com", "client-id")  # reads discovery here
attempt = client.begin_login("http://127.0.0.1:53124/callback", ["openid", "offline_access"])
# Open attempt.authorize_url in the browser, and read the callback on that port.
tokens = client.exchange_code(attempt, code, state, iss)
```

Your program listens on `127.0.0.1` or `::1` itself, and keeps the tokens in the key store of the operating system. Only the ID token is checked here. The access token is for the API to check.

## API

```python
from centarisone.core import HttpTransport
from centarisone.verify import Resource, Verifier, VerifyError, check_permission

verifier = Verifier("https://auth.example.com", "1234567890123456")  # reads discovery here
claims = verifier.verify_access_token(token)  # VerifyError: answer 401

decision = check_permission(
    HttpTransport().post_json_bearer,
    "https://auth.example.com",
    token,
    "stock.read",
    Resource("stock", "42", {"outlet": "north"}),
    {},
)
decision.allowed
```

## Errors

All are a `CentarisoneError`. None holds a secret, a code, a token or the body of an answer.

| Error | Meaning |
| --- | --- |
| `StateMismatch`, `CallbackIssuerMismatch` | The callback is not of this attempt. No request was made |
| `IdTokenInvalid`, `VerifyError` | The ID token or the access token was refused. `reason` says why |
| `InvalidGrant` | The person signs in again |
| `InvalidClient` | The `client_id` or the secret is wrong |
| `Unavailable` | No connection, 429 or 5xx |
| `UnexpectedAnswer` | Any other answer |
| `InvalidArgument` | A setting or an argument is wrong. No request was made. Also a `ValueError` |
| Another `CoreError` | Discovery or the key set is not usable |

## HTTP

The default transport gives up after 10 seconds, reads at most 1 MiB, follows no redirect, never retries and does not use a proxy. To use your own, for example httpx:

```python
import httpx

http = httpx.Client(timeout=10, follow_redirects=False)


def get(url):
    answer = http.get(url)
    return answer.status_code, answer.text


def post_form(url, form, authorization):
    answer = http.post(url, data=form, headers={"Authorization": authorization})
    return answer.status_code, answer.text


client = WebClient(..., http_get=get, http_post_form=post_form)
```

`PkceClient` calls `post_form(url, form)` without the third argument. Your transport must have a time limit, must not follow a redirect and must not retry: codes and refresh tokens work once.

The calls block. In async code, use `await asyncio.to_thread(client.refresh, token)`. The clients are safe to share between threads.

## Development

`make check` runs everything. The behavior is decided in [`contract/auth/`](contract/auth/README.md), a copy of `auth/` in the `openapi` repository. `make contract-refresh` takes a new copy.

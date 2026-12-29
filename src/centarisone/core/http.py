"""The default HTTP transport, on the standard library. An application can pass its own callables
instead; what those must do is in the README."""

from __future__ import annotations

import contextlib
import socket
import ssl
import threading
import time
from collections.abc import Callable
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from importlib.metadata import PackageNotFoundError, version
from urllib.parse import SplitResult, urlencode

from .errors import AnswerTooLarge, InvalidArgument, Unavailable
from .text import parse_url

MAX_ANSWER_BYTES = 1024 * 1024
DEFAULT_TIMEOUT_SECS = 10.0

# (status, body) for a GET.
HttpGet = Callable[[str], tuple[int, str]]
# (url, form) for a client without a secret.
HttpPostForm = Callable[[str, dict[str, str]], tuple[int, str]]
# (url, form, value of the Authorization header) for a client with a secret.
HttpPostFormAuthorized = Callable[[str, dict[str, str], str], tuple[int, str]]
# (url, bearer token, JSON body)
HttpPostJsonBearer = Callable[[str, str, str], tuple[int, str]]

try:
    _USER_AGENT = f"centarisone-python/{version('centarisone')}"
except PackageNotFoundError:
    _USER_AGENT = "centarisone-python"


class HttpTransport:
    """Follows no redirect, retries nothing, gives up after `timeout_secs` and reads at most 1 MiB.
    It does not use the proxy settings of the environment. Safe to share between threads."""

    def __init__(self, timeout_secs: float = DEFAULT_TIMEOUT_SECS) -> None:
        if not timeout_secs > 0:
            raise InvalidArgument("timeout_secs must be more than 0")
        self._timeout_secs = timeout_secs
        self._tls = ssl.create_default_context()

    def get(self, url: str) -> tuple[int, str]:
        return self._send("GET", url, {}, None)

    def post_form(self, url: str, form: dict[str, str], authorization: str | None = None) -> tuple[int, str]:
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if authorization is not None:
            headers["Authorization"] = authorization
        return self._send("POST", url, headers, urlencode(form).encode("ascii"))

    def post_json_bearer(self, url: str, access_token: str, body: str) -> tuple[int, str]:
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {access_token}"}
        return self._send("POST", url, headers, body.encode("utf-8"))

    def _send(self, method: str, url: str, headers: dict[str, str], body: bytes | None) -> tuple[int, str]:
        parts = parse_url(url)
        if parts is None:
            raise InvalidArgument("not an http(s) address")
        try:
            return self._request(method, parts, headers, body)
        except (OSError, HTTPException, ValueError) as e:
            failure = type(e).__name__
        # Raised out here so that it does not carry the original, whose text can quote a header.
        raise Unavailable(failure)

    def _request(
        self, method: str, parts: SplitResult, headers: dict[str, str], body: bytes | None
    ) -> tuple[int, str]:
        deadline = time.monotonic() + self._timeout_secs
        host = parts.hostname or ""
        connection = (
            HTTPSConnection(host, parts.port or 443, timeout=self._timeout_secs, context=self._tls)
            if parts.scheme == "https"
            else HTTPConnection(host, parts.port or 80, timeout=self._timeout_secs)
        )
        timed_out = threading.Event()

        timer: threading.Timer | None = None
        try:
            connection.connect()
            # Kept here because http.client forgets it as soon as the answer's headers are read.
            sock = connection.sock

            def give_up() -> None:
                timed_out.set()
                # The plain socket's shutdown: ssl.SSLSocket's would pull TLS from under the read.
                with contextlib.suppress(OSError):
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)

            # The socket's own time limit starts again with every byte, so a slow server could hold us.
            timer = threading.Timer(max(deadline - time.monotonic(), 0), give_up)
            timer.daemon = True
            timer.start()
            target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            common = {"Accept": "application/json", "User-Agent": _USER_AGENT, "Connection": "close"}
            connection.request(method, target, body=body, headers=common | headers)
            with connection.getresponse() as response:
                data = response.read(MAX_ANSWER_BYTES + 1)
                missing = response.length
            if len(data) > MAX_ANSWER_BYTES:
                raise AnswerTooLarge
            if missing:
                raise ConnectionError
            if timed_out.is_set():
                raise TimeoutError
            return response.status, data.decode("utf-8", "replace")
        except (OSError, HTTPException, ValueError):
            if timed_out.is_set():
                raise TimeoutError from None
            raise
        finally:
            if timer is not None:
                timer.cancel()
            connection.close()

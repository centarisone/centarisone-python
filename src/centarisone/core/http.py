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
    The time limit covers connecting, TLS and the answer; a slow DNS lookup can go past it. It does
    not use the proxy settings of the environment. Safe to share between threads."""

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
        sent = threading.Event()
        try:
            return self._request(method, parts, headers, body, sent)
        except (OSError, HTTPException, ValueError) as e:
            failure = type(e).__name__
        # Raised out here so that it does not carry the original, whose text can quote a header.
        raise Unavailable(failure, request_sent=sent.is_set())

    def _request(
        self,
        method: str,
        parts: SplitResult,
        headers: dict[str, str],
        body: bytes | None,
        sent: threading.Event,
    ) -> tuple[int, str]:
        deadline = time.monotonic() + self._timeout_secs
        host, tls = parts.hostname or "", parts.scheme == "https"
        port = parts.port or (443 if tls else 80)
        timed_out = threading.Event()
        sock = _connect(host, port, deadline)
        connection = HTTPSConnection(host, port, context=self._tls) if tls else HTTPConnection(host, port)
        timer: threading.Timer | None = None
        try:
            if tls:
                sock = self._tls.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)

            def give_up() -> None:
                timed_out.set()
                # The plain socket's shutdown: ssl.SSLSocket's would pull TLS from under the read.
                with contextlib.suppress(OSError):
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)

            # The socket's own time limit starts again with every byte, so a slow server could hold us.
            timer = threading.Timer(max(deadline - time.monotonic(), 0), give_up)
            timer.daemon = True
            timer.start()
            if isinstance(sock, ssl.SSLSocket):
                sock.do_handshake()
            connection.sock = sock
            target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            common = {"Accept": "application/json", "User-Agent": _USER_AGENT, "Connection": "close"}
            if timed_out.is_set():
                raise TimeoutError
            sent.set()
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
            sock.close()


def _connect(host: str, port: int, deadline: float) -> socket.socket:
    """Tries each address of `host`, all within the one deadline. The DNS lookup itself cannot be
    stopped, but its time counts."""
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    failure: OSError = OSError("no address")
    for i, (family, kind, protocol, _, address) in enumerate(addresses):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        sock = socket.socket(family, kind, protocol)
        try:
            sock.settimeout(left / (len(addresses) - i))
            sock.connect(address)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(max(deadline - time.monotonic(), 0.001))
            return sock
        except OSError as e:
            sock.close()
            failure = e
    raise failure

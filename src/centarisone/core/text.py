"""Small helpers for input that is not trusted."""

from __future__ import annotations

import json
import math
import secrets
from typing import Any
from urllib.parse import SplitResult, urlsplit


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _finite(text: str) -> float:
    value = float(text)
    if math.isinf(value):
        raise ValueError("the number is out of range")
    return value


def _whole(text: str) -> int:
    value = int(text)
    _finite(text)
    return value


def parse_json(body: str | bytes) -> Any:
    """The parsed body, or `None`. It never raises, because a JSON error keeps the whole body.
    UTF-8 only, and no number that a 64-bit float cannot hold."""
    try:
        text = body.decode("utf-8") if isinstance(body, bytes) else body
        return json.loads(text, parse_constant=_no_constant, parse_float=_finite, parse_int=_whole)
    except (ValueError, RecursionError):
        return None


def parse_url(url: object) -> SplitResult | None:
    """An `http` or `https` URL with a host and without user info or fragment, or `None`."""
    if not isinstance(url, str) or not url.isascii():
        return None
    # urlsplit drops tabs and newlines without a word, and reads a backslash other than browsers do.
    if any(c <= " " or c in "\\#\x7f" for c in url):
        return None
    try:
        parts = urlsplit(url)
        _ = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname or "@" in parts.netloc:
        return None
    return parts


def same_secret(received: object, expected: str) -> bool:
    """Compares in constant time. `False` for anything that is not text, and for empty text."""
    if not isinstance(received, str) or not received:
        return False
    return secrets.compare_digest(
        received.encode("utf-8", "surrogatepass"), expected.encode("utf-8", "surrogatepass")
    )

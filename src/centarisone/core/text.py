"""Small helpers for input that is not trusted."""

from __future__ import annotations

import json
import secrets
from typing import Any
from urllib.parse import SplitResult, urlsplit


def parse_json(body: str | bytes) -> Any:
    """The parsed body, or `None`. It never raises, because a JSON error keeps the whole body."""
    try:
        return json.loads(body)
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

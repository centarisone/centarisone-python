"""Loopback redirect URI matching, mirroring centarisone's own server-side rule so this client
never builds a request centarisone would then reject. Contract:
`contract/auth/pkce/redirect-uri.md`."""

from __future__ import annotations

from urllib.parse import urlunsplit

from centarisone.core.text import parse_url

_LOOPBACK_IPS = ("127.0.0.1", "::1")


def _without_port(uri: str) -> str | None:
    """`uri` normalized with its port stripped, when it is `http` to a loopback IP literal
    with no fragment. `None` otherwise (not loopback, wrong scheme, or has a fragment)."""
    parts = parse_url(uri)
    if parts is None or parts.scheme != "http" or parts.hostname not in _LOOPBACK_IPS:
        return None
    netloc = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))


def allows_redirect(registered: str, requested: str) -> bool:
    """`requested` is allowed against `registered` for a public client: identical, or both
    `http` to the same loopback IP literal differing only in port. The literal hostname
    `localhost` gets no such exception (RFC 8252 §8.3)."""
    if registered == requested:
        return True
    a, b = _without_port(registered), _without_port(requested)
    return a is not None and a == b


def is_literal_localhost(uri: str) -> bool:
    """`True` if `uri`'s host is the literal hostname `localhost`: may not resolve to
    loopback (RFC 8252 §8.3)."""
    parts = parse_url(uri)
    return parts is not None and parts.hostname == "localhost"


def is_loopback_http_uri(uri: str) -> bool:
    """`True` only for a redirect URI this package's own authorize request may legitimately
    build: `http` to the literal loopback IP (`127.0.0.1` or `::1`), any port, no fragment.
    It is the allowlist a caller's own `redirect_uri` must satisfy before `begin_login` uses it.
    **Not** satisfied by the hostname `localhost` (use `is_literal_localhost` to explain that
    specific rejection) and **not** satisfied by any non-loopback host, including a fully
    remote one."""
    return _without_port(uri) is not None

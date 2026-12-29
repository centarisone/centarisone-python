"""Parsing a centarisone OIDC discovery document. Contract: `contract/auth/core/discovery.md`."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .errors import DiscoveryError
from .text import parse_url

_REQUIRED_FIELDS = ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")
_OPTIONAL_FIELDS = ("revocation_endpoint", "end_session_endpoint")
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class Discovery:
    """The fields a client needs out of `/.well-known/openid-configuration`. Unknown fields in
    the source document are ignored."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    # Never hardcoded by a caller (e.g. as `/oauth/v2/keys`): always read from here, since
    # centarisone may move it.
    jwks_uri: str
    revocation_endpoint: str | None = None
    end_session_endpoint: str | None = None


def _origin(url: object) -> tuple[str, str | None, int] | None:
    parts = parse_url(url)
    if parts is None:
        return None
    port = _DEFAULT_PORTS[parts.scheme] if parts.port is None else parts.port
    return (parts.scheme, parts.hostname, port)


def parse_discovery(document: dict[str, Any]) -> Discovery:
    """Parses a discovery document. Fails if `document` is not a dict, any of the four required
    fields is missing or not a string, or an endpoint is not on the origin of `issuer`."""
    if not isinstance(document, dict):
        raise DiscoveryError(f"discovery document must be an object, got {type(document).__name__}")

    missing = [f for f in _REQUIRED_FIELDS if not isinstance(document.get(f), str)]
    if missing:
        raise DiscoveryError(f"discovery document missing required field(s): {missing}")

    fields = {f: document[f] for f in _REQUIRED_FIELDS}
    fields |= {f: document[f] for f in _OPTIONAL_FIELDS if document.get(f) is not None}

    origin = _origin(fields["issuer"])
    if origin is None:
        raise DiscoveryError("discovery document's issuer is not an http(s) address")
    elsewhere = [f for f, url in fields.items() if _origin(url) != origin]
    if elsewhere:
        raise DiscoveryError(f"discovery document has endpoint(s) not on the issuer's origin: {elsewhere}")

    return Discovery(**fields)

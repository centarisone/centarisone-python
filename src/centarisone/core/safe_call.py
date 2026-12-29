"""Calling a transport that the application may have written."""

from __future__ import annotations

from collections.abc import Callable
from typing import ParamSpec, TypeVar

from .errors import CentarisoneError, Unavailable

P = ParamSpec("P")
T = TypeVar("T")


def safe_call(fn: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
    """Any failure becomes `Unavailable` with only the name of its type, because the original can
    hold the request with its secrets. Whether the request went out is then not known."""
    try:
        return fn(*args, **kwargs)
    except CentarisoneError:
        raise
    except Exception as e:
        failure = type(e).__name__
    raise Unavailable(failure)

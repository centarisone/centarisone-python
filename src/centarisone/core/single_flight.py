"""One call at a time, whose result everybody who waited shares."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Generic, TypeVar

from .errors import Unavailable, fresh_copy

T = TypeVar("T")


class _Call(Generic[T]):
    def __init__(self) -> None:
        self.started = time.monotonic()
        self.done = threading.Event()
        self.result: tuple[T] | None = None
        self.error: Exception | None = None


class SingleFlight(Generic[T]):
    """The lock is never held while `fn` runs, so a slow `fn` holds up only those who need it."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._call: _Call[T] | None = None

    def run(self, fn: Callable[[], T], limit_secs: float | None = None) -> tuple[T, bool]:
        """The result, and whether this caller ran `fn` itself. Each who waited gets an
        error of its own, since an exception carries the traceback and locals of who raised it.
        Nobody waits for an `fn` that has run for `limit_secs`: they get `Unavailable`. The caller
        that runs it has no such limit."""
        while True:
            with self._lock:
                running = self._call
                if running is None:
                    mine = self._call = _Call[T]()
            if running is None:
                return self._lead(mine, fn), True
            left = None if limit_secs is None else limit_secs - (time.monotonic() - running.started)
            if not running.done.wait(None if left is None else max(left, 0)):
                raise Unavailable("a request that is under way takes too long", request_sent=False)
            if running.error is not None:
                raise fresh_copy(running.error)
            if running.result is not None:
                return running.result[0], False

    def _lead(self, call: _Call[T], fn: Callable[[], T]) -> T:
        try:
            value = fn()
            call.result = (value,)
            return value
        except Exception as e:
            call.error = fresh_copy(e)
            raise
        finally:
            with self._lock:
                self._call = None
            call.done.set()

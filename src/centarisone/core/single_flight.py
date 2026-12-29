"""One call at a time, whose result everybody who waited shares."""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Generic, TypeVar

from .errors import Unavailable, fresh_copy

T = TypeVar("T")


class _Call(Generic[T]):
    def __init__(self) -> None:
        self.done = threading.Event()
        self.result: tuple[T] | None = None
        self.error: Exception | None = None


class SingleFlight(Generic[T]):
    """The lock is never held while `fn` runs, so a slow `fn` holds up only those who need it."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._call: _Call[T] | None = None

    def run(self, fn: Callable[[], T], wait_secs: float | None = None) -> tuple[T, bool]:
        """The result, and whether this caller ran `fn` itself. Each who waited gets an
        error of its own, since an exception carries the traceback and locals of who raised it.
        Who waited `wait_secs` gets `Unavailable`; the caller that runs `fn` has no such limit."""
        while True:
            with self._lock:
                running = self._call
                if running is None:
                    mine = self._call = _Call[T]()
            if running is None:
                return self._lead(mine, fn), True
            if not running.done.wait(wait_secs):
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

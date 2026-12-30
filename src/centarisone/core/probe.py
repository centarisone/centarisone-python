"""Whether the issuer answers now."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

WAIT_SECS = 3


class _Running:
    def __init__(self) -> None:
        self.started_at = time.monotonic()
        self.ended = threading.Event()
        self.good = False


class Probe:
    """All callers within `WAIT_SECS` share one request, so that they do not pile up while the
    issuer hangs. After that it is given up, and the next caller starts another."""

    def __init__(self, ask: Callable[[], object]) -> None:
        self._ask = ask
        self._lock = threading.Lock()
        self._running: _Running | None = None

    def is_good(self) -> bool:
        with self._lock:
            running = self._running
            if running is None or running.ended.is_set() or _age(running) >= WAIT_SECS:
                running = self._running = self._start()
        running.ended.wait(max(WAIT_SECS - _age(running), 0))
        return running.good

    def _start(self) -> _Running:
        running = _Running()

        def run() -> None:
            try:
                self._ask()
                running.good = True
            except Exception:
                running.good = False
            finally:
                running.ended.set()

        try:
            threading.Thread(target=run, name="centarisone-available", daemon=True).start()
        except RuntimeError:
            running.ended.set()
        return running


def _age(running: _Running) -> float:
    return time.monotonic() - running.started_at

"""Merkezi iptal mekanizması — threading.Event tabanlı cancellation token."""

from __future__ import annotations

import threading
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Callable, Iterator, TypeVar

T = TypeVar("T")


class CancellationToken:
    def __init__(self):
        self._event = threading.Event()

    def cancel(self):
        self._event.set()

    @property
    def is_cancelled(self) -> bool:
        return self._event.is_set()

    def check(self):
        if self._event.is_set():
            raise CancelledError("İşlem iptal edildi")

    def wait(self, timeout: float | None = None) -> bool:
        return self._event.wait(timeout)


class CancelledError(Exception):
    pass


def bounded_submit(
    pool: ThreadPoolExecutor,
    fn: Callable,
    items: Iterator,
    token: CancellationToken,
    max_pending: int = 100,
    on_result: Callable | None = None,
    on_progress: Callable[[int, int], None] | None = None,
    total: int = 0,
):
    pending: set[Future] = set()
    done_count = 0

    for item in items:
        if token.is_cancelled:
            break
        while len(pending) >= max_pending:
            if token.is_cancelled:
                break
            finished = set()
            for f in pending:
                if f.done():
                    finished.add(f)
                    done_count += 1
                    if on_result:
                        try:
                            on_result(f.result())
                        except Exception:
                            pass
                    if on_progress:
                        on_progress(done_count, total)
            pending -= finished
            if len(pending) >= max_pending:
                token.wait(0.05)

        if token.is_cancelled:
            break
        fut = pool.submit(fn, item)
        pending.add(fut)

    for f in pending:
        if token.is_cancelled:
            f.cancel()
            continue
        try:
            result = f.result(timeout=0.5)
            done_count += 1
            if on_result:
                on_result(result)
            if on_progress:
                on_progress(done_count, total)
        except Exception:
            done_count += 1
            if on_progress:
                on_progress(done_count, total)

    return done_count

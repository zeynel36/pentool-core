"""core/cancellation.py birim testleri."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from core.cancellation import CancellationToken, CancelledError, bounded_submit


class TestCancellationToken:
    def test_initial_state(self):
        token = CancellationToken()
        assert token.is_cancelled is False

    def test_cancel(self):
        token = CancellationToken()
        token.cancel()
        assert token.is_cancelled is True

    def test_check_raises(self):
        token = CancellationToken()
        token.cancel()
        with pytest.raises(CancelledError):
            token.check()

    def test_check_no_raise(self):
        token = CancellationToken()
        token.check()

    def test_wait_timeout(self):
        token = CancellationToken()
        t0 = time.perf_counter()
        token.wait(0.05)
        elapsed = time.perf_counter() - t0
        assert elapsed >= 0.04

    def test_wait_cancelled(self):
        token = CancellationToken()

        def cancel_later():
            time.sleep(0.05)
            token.cancel()

        threading.Thread(target=cancel_later, daemon=True).start()
        result = token.wait(2.0)
        assert result is True
        assert token.is_cancelled is True

    def test_cancel_idempotent(self):
        token = CancellationToken()
        token.cancel()
        token.cancel()
        assert token.is_cancelled is True


class TestBoundedSubmit:
    def test_processes_all_items(self):
        token = CancellationToken()
        results = []

        def on_result(r):
            if r is not None:
                results.append(r)

        with ThreadPoolExecutor(max_workers=2) as pool:
            bounded_submit(
                pool, lambda x: x * 2, iter(range(10)),
                token, max_pending=3, on_result=on_result, total=10
            )

        assert sorted(results) == [0, 2, 4, 6, 8, 10, 12, 14, 16, 18]

    def test_stops_on_cancel(self):
        token = CancellationToken()
        count = 0

        def slow_fn(x):
            nonlocal count
            count += 1
            time.sleep(0.05)
            return x

        def cancel_soon():
            time.sleep(0.1)
            token.cancel()

        threading.Thread(target=cancel_soon, daemon=True).start()

        with ThreadPoolExecutor(max_workers=2) as pool:
            bounded_submit(
                pool, slow_fn, iter(range(1000)),
                token, max_pending=5, total=1000
            )

        assert count < 1000

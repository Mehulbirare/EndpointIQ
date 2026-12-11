"""Interruptible interval scheduling helpers for continuous sync/async monitoring."""

from __future__ import annotations

import asyncio
import threading
import time


class IntervalScheduler:
    """Computes drift-compensated cycle delays and supports immediate cancellation."""

    def __init__(self, interval_seconds: float) -> None:
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive.")
        self._interval = float(interval_seconds)

    @property
    def interval_seconds(self) -> float:
        return self._interval

    def remaining_delay(self, cycle_started_monotonic: float) -> float:
        """Return remaining seconds until the next cycle, floored at 0.0."""
        elapsed = time.perf_counter() - cycle_started_monotonic
        return max(0.0, self._interval - elapsed)

    def wait_sync(
        self,
        cycle_started_monotonic: float,
        stop_event: threading.Event,
    ) -> bool:
        """Wait until next cycle or until stop_event is set. Return True if stopped."""
        delay = self.remaining_delay(cycle_started_monotonic)
        if delay <= 0:
            return stop_event.is_set()
        return stop_event.wait(timeout=delay)

    async def wait_async(
        self,
        cycle_started_monotonic: float,
        stop_event: asyncio.Event,
    ) -> bool:
        """Asynchronously wait until next cycle or stop_event. Return True if stopped."""
        if stop_event.is_set():
            return True
        delay = self.remaining_delay(cycle_started_monotonic)
        if delay <= 0:
            return False
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=delay)
            return True
        except asyncio.TimeoutError:
            return stop_event.is_set()

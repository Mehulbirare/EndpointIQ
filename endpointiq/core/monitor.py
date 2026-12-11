"""Continuous API monitoring engine with failure/recovery tracking and graceful shutdown."""

from __future__ import annotations

import asyncio
import inspect
import signal
import threading
import time
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from endpointiq.config import EndpointConfig
from endpointiq.core.health import HealthChecker
from endpointiq.core.scheduler import IntervalScheduler
from endpointiq.models import CheckResult, HealthStatus
from endpointiq.storage.history import HistoryStore, MonitoringEventRecord


class MonitoringEventType(str, Enum):
    """State transitions and alert triggers emitted during continuous monitoring."""

    FAILURE_DETECTED = "failure_detected"
    REPEATED_ERRORS = "repeated_errors"
    SLOW_RESPONSE = "slow_response"
    RECOVERY_DETECTED = "recovery_detected"


class MonitoringEvent(BaseModel):
    """Structured event produced when an endpoint changes state or exceeds thresholds."""

    endpoint_name: str
    event_type: MonitoringEventType
    previous_status: HealthStatus | None = None
    new_status: HealthStatus
    consecutive_failures: int = Field(ge=0)
    result: CheckResult
    message: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EndpointState(BaseModel):
    """Mutable state tracked per endpoint across monitoring cycles."""

    last_status: HealthStatus | None = None
    consecutive_failures: int = 0
    consecutive_slow: int = 0
    in_outage: bool = False
    total_checks: int = 0
    up_checks: int = 0

    @property
    def uptime_percentage(self) -> float:
        if self.total_checks == 0:
            return 0.0
        return round((self.up_checks / self.total_checks) * 100.0, 2)


class MonitorReport(BaseModel):
    """Summary returned when a monitoring session concludes."""

    cycles_completed: int = Field(ge=0)
    total_checks: int = Field(ge=0)
    events: list[MonitoringEvent] = Field(default_factory=list)
    last_results: list[CheckResult] = Field(default_factory=list)
    uptime_by_endpoint: dict[str, float] = Field(default_factory=dict)
    stopped_gracefully: bool = True


class StateTracker:
    """Tracks endpoint health transitions, repeated failures, slow spikes, and recoveries."""

    def __init__(self, *, repeated_error_threshold: int = 3) -> None:
        if repeated_error_threshold < 1:
            raise ValueError("repeated_error_threshold must be >= 1.")
        self._repeated_threshold = repeated_error_threshold
        self._states: dict[str, EndpointState] = {}

    def get_state(self, endpoint_name: str) -> EndpointState | None:
        return self._states.get(endpoint_name)

    def all_uptimes(self) -> dict[str, float]:
        return {name: state.uptime_percentage for name, state in self._states.items()}

    def process_result(self, result: CheckResult) -> list[MonitoringEvent]:
        """Update endpoint state and return any transition events detected."""
        state = self._states.setdefault(result.name, EndpointState())
        prev_status = state.last_status
        events: list[MonitoringEvent] = []

        state.total_checks += 1
        if result.is_up:
            state.up_checks += 1
            was_in_outage = state.in_outage
            state.consecutive_failures = 0
            state.in_outage = False

            if was_in_outage:
                events.append(
                    MonitoringEvent(
                        endpoint_name=result.name,
                        event_type=MonitoringEventType.RECOVERY_DETECTED,
                        previous_status=prev_status,
                        new_status=result.status,
                        consecutive_failures=0,
                        result=result,
                        message=(
                            f"Endpoint '{result.name}' recovered "
                            f"(HTTP {result.status_code}, {result.response_time:.2f}ms)."
                        ),
                    )
                )

            if result.is_slow:
                state.consecutive_slow += 1
                events.append(
                    MonitoringEvent(
                        endpoint_name=result.name,
                        event_type=MonitoringEventType.SLOW_RESPONSE,
                        previous_status=prev_status,
                        new_status=result.status,
                        consecutive_failures=0,
                        result=result,
                        message=(
                            f"Endpoint '{result.name}' responded slowly "
                            f"({result.response_time:.2f}ms)."
                        ),
                    )
                )
            else:
                state.consecutive_slow = 0
        else:
            state.consecutive_failures += 1
            state.consecutive_slow = 0

            if not state.in_outage:
                state.in_outage = True
                events.append(
                    MonitoringEvent(
                        endpoint_name=result.name,
                        event_type=MonitoringEventType.FAILURE_DETECTED,
                        previous_status=prev_status,
                        new_status=result.status,
                        consecutive_failures=state.consecutive_failures,
                        result=result,
                        message=(
                            f"Endpoint '{result.name}' became unavailable: "
                            f"{result.error or 'unexpected response'}."
                        ),
                    )
                )

            if state.consecutive_failures >= self._repeated_threshold:
                events.append(
                    MonitoringEvent(
                        endpoint_name=result.name,
                        event_type=MonitoringEventType.REPEATED_ERRORS,
                        previous_status=prev_status,
                        new_status=result.status,
                        consecutive_failures=state.consecutive_failures,
                        result=result,
                        message=(
                            f"Endpoint '{result.name}' failed {state.consecutive_failures} "
                            f"consecutive times: {result.error or 'unexpected response'}."
                        ),
                    )
                )

        state.last_status = result.status
        return events


CycleCallback = Callable[[int, list[CheckResult]], Any]
EventCallback = Callable[[MonitoringEvent], Any]


def _maybe_install_signal_handlers(on_stop: Callable[[], None]) -> dict[int, Any]:
    if threading.current_thread() is not threading.main_thread():
        return {}
    previous: dict[int, Any] = {}
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is None:
            continue
        try:
            previous[sig] = signal.getsignal(sig)

            def _handler(_signum: int, _frame: object) -> None:
                on_stop()

            signal.signal(sig, _handler)
        except (ValueError, OSError):
            continue
    return previous


def _restore_signal_handlers(previous: dict[int, Any]) -> None:
    for sig, handler in previous.items():
        try:
            signal.signal(sig, handler)
        except (ValueError, OSError):
            continue


class ContinuousMonitor:
    """Runs periodic sync or async monitoring cycles with history persistence and alerts."""

    def __init__(
        self,
        checker: HealthChecker,
        *,
        interval_seconds: float = 60.0,
        concurrency: int = 5,
        repeated_error_threshold: int = 3,
        history_store: HistoryStore | None = None,
    ) -> None:
        self._checker = checker
        self._interval_seconds = interval_seconds
        self._concurrency = concurrency
        self._repeated_threshold = repeated_error_threshold
        self._history_store = history_store
        self._sync_stop_event = threading.Event()
        self._async_stop_event: asyncio.Event | None = None

    def request_stop(self) -> None:
        """Signal any active sync or async monitoring loop to stop gracefully."""
        self._sync_stop_event.set()
        if self._async_stop_event is not None:
            self._async_stop_event.set()

    def _persist_cycle(
        self,
        endpoints: Sequence[EndpointConfig],
        results: list[CheckResult],
        events: list[MonitoringEvent],
    ) -> None:
        if self._history_store is None:
            return
        for ep in endpoints:
            if ep.enabled:
                self._history_store.save_endpoint(ep)
        self._history_store.save_results(results)
        for ev in events:
            self._history_store.save_event(
                MonitoringEventRecord(
                    endpoint_name=ev.endpoint_name,
                    event_type=ev.event_type.value,
                    previous_status=ev.previous_status.value if ev.previous_status else None,
                    new_status=ev.new_status.value,
                    message=ev.message,
                    created_at=ev.timestamp,
                )
            )

    def run(
        self,
        endpoints: Sequence[EndpointConfig],
        *,
        max_cycles: int | None = None,
        interval_seconds: float | None = None,
        concurrency: int | None = None,
        on_cycle: CycleCallback | None = None,
        on_event: EventCallback | None = None,
        install_signal_handlers: bool = False,
    ) -> MonitorReport:
        """Run continuous synchronous monitoring until stopped or max_cycles is reached."""
        self._sync_stop_event.clear()
        scheduler = IntervalScheduler(interval_seconds or self._interval_seconds)
        tracker = StateTracker(repeated_error_threshold=self._repeated_threshold)
        all_events: list[MonitoringEvent] = []
        last_results: list[CheckResult] = []
        cycles = 0
        total_checks = 0
        prev_signals: dict[int, Any] = {}

        if install_signal_handlers:
            prev_signals = _maybe_install_signal_handlers(self.request_stop)

        try:
            while not self._sync_stop_event.is_set():
                if max_cycles is not None and cycles >= max_cycles:
                    break

                cycle_start = time.perf_counter()
                results = self._checker.check_many(
                    endpoints,
                    concurrency=concurrency or self._concurrency,
                )
                cycles += 1
                total_checks += len(results)
                last_results = results

                cycle_events: list[MonitoringEvent] = []
                for res in results:
                    cycle_events.extend(tracker.process_result(res))

                self._persist_cycle(endpoints, results, cycle_events)
                all_events.extend(cycle_events)

                for ev in cycle_events:
                    if on_event is not None:
                        on_event(ev)
                if on_cycle is not None:
                    on_cycle(cycles, results)

                if max_cycles is not None and cycles >= max_cycles:
                    break

                if scheduler.wait_sync(cycle_start, self._sync_stop_event):
                    break
        finally:
            if prev_signals:
                _restore_signal_handlers(prev_signals)

        return MonitorReport(
            cycles_completed=cycles,
            total_checks=total_checks,
            events=all_events,
            last_results=last_results,
            uptime_by_endpoint=tracker.all_uptimes(),
            stopped_gracefully=True,
        )

    async def arun(
        self,
        endpoints: Sequence[EndpointConfig],
        *,
        max_cycles: int | None = None,
        interval_seconds: float | None = None,
        concurrency: int | None = None,
        on_cycle: CycleCallback | None = None,
        on_event: EventCallback | None = None,
        install_signal_handlers: bool = False,
    ) -> MonitorReport:
        """Run continuous asynchronous monitoring until stopped or max_cycles is reached."""
        self._sync_stop_event.clear()
        self._async_stop_event = asyncio.Event()
        scheduler = IntervalScheduler(interval_seconds or self._interval_seconds)
        tracker = StateTracker(repeated_error_threshold=self._repeated_threshold)
        all_events: list[MonitoringEvent] = []
        last_results: list[CheckResult] = []
        cycles = 0
        total_checks = 0
        prev_signals: dict[int, Any] = {}

        if install_signal_handlers:
            prev_signals = _maybe_install_signal_handlers(self.request_stop)

        try:
            while not self._async_stop_event.is_set() and not self._sync_stop_event.is_set():
                if max_cycles is not None and cycles >= max_cycles:
                    break

                cycle_start = time.perf_counter()
                results = await self._checker.acheck_many(
                    endpoints,
                    concurrency=concurrency or self._concurrency,
                )
                cycles += 1
                total_checks += len(results)
                last_results = results

                cycle_events: list[MonitoringEvent] = []
                for res in results:
                    cycle_events.extend(tracker.process_result(res))

                self._persist_cycle(endpoints, results, cycle_events)
                all_events.extend(cycle_events)

                for ev in cycle_events:
                    if on_event is not None:
                        cb_res = on_event(ev)
                        if inspect.isawaitable(cb_res):
                            await cb_res
                if on_cycle is not None:
                    cycle_res = on_cycle(cycles, results)
                    if inspect.isawaitable(cycle_res):
                        await cycle_res

                if max_cycles is not None and cycles >= max_cycles:
                    break

                if await scheduler.wait_async(cycle_start, self._async_stop_event):
                    break
        finally:
            if prev_signals:
                _restore_signal_handlers(prev_signals)

        return MonitorReport(
            cycles_completed=cycles,
            total_checks=total_checks,
            events=all_events,
            last_results=last_results,
            uptime_by_endpoint=tracker.all_uptimes(),
            stopped_gracefully=True,
        )

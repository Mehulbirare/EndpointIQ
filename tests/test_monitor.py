"""Tests for continuous sync/async monitoring, failure/recovery detection, and shutdown."""

from __future__ import annotations

import asyncio
import threading
import time
from pathlib import Path

import httpx
import pytest

from endpointiq import EndpointIQ, HealthStatus, MonitoringEventType


def test_sync_continuous_monitoring_failure_repeated_and_recovery(tmp_path: Path) -> None:
    cycle_num = {"value": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        c = cycle_num["value"]
        # Cycles 1, 2, 3 fail; cycle 4 recovers!
        if c in (1, 2, 3):
            return httpx.Response(503)
        return httpx.Response(200, json={"ok": True})

    def before_cycle(cycle: int, results: list[object]) -> None:
        cycle_num["value"] = cycle + 1

    cycle_num["value"] = 1
    db_path = tmp_path / "monitor.db"

    with EndpointIQ(
        interval=0.01,
        storage_path=db_path,
        sync_transport=httpx.MockTransport(handler),
    ) as iq:
        iq.config.monitoring.interval = 0.01
        iq.add_endpoint(name="Auth API", url="https://api.example.com/auth")

        observed_events: list[MonitoringEventType] = []
        report = iq.monitor(
            max_cycles=4,
            interval=0.01,
            on_cycle=lambda c, r: before_cycle(c, r),
            on_event=lambda ev: observed_events.append(ev.event_type),
        )

        assert report.cycles_completed == 4
        assert report.total_checks == 4
        assert report.stopped_gracefully is True
        assert report.uptime_by_endpoint["Auth API"] == 25.0
        assert report.last_results[0].status == HealthStatus.HEALTHY

        assert MonitoringEventType.FAILURE_DETECTED in observed_events
        assert MonitoringEventType.REPEATED_ERRORS in observed_events
        assert MonitoringEventType.RECOVERY_DETECTED in observed_events

        uptime = iq.get_uptime(endpoint_name="Auth API")
        assert uptime.total_checks == 4
        assert uptime.up_checks == 1
        assert uptime.uptime_percentage == 25.0
        assert len(iq.get_history(endpoint_name="Auth API")) == 4


def test_sync_monitoring_graceful_early_stop() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200)

    with EndpointIQ(sync_transport=httpx.MockTransport(handler)) as iq:
        iq.add_endpoint(name="Fast API", url="https://api.example.com/fast")

        def trigger_stop() -> None:
            time.sleep(0.05)
            iq.stop_monitoring()

        stopper = threading.Thread(target=trigger_stop, daemon=True)
        stopper.start()
        t0 = time.perf_counter()
        # 30s interval must abort immediately when stop_monitoring() is called
        report = iq.monitor(interval=30.0)
        elapsed = time.perf_counter() - t0
        stopper.join(timeout=1.0)

    assert report.cycles_completed >= 1
    assert report.stopped_gracefully is True
    assert elapsed < 2.0


@pytest.mark.asyncio
async def test_async_continuous_monitoring_and_early_stop(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    async with EndpointIQ(
        storage_path=tmp_path / "async_mon.db",
        async_transport=httpx.MockTransport(handler),
    ) as iq:
        iq.add_endpoint(name="Async API", url="https://api.example.com/async")

        async def stop_soon() -> None:
            await asyncio.sleep(0.05)
            iq.stop_monitoring()

        stop_task = asyncio.create_task(stop_soon())
        t0 = time.perf_counter()
        report = await iq.amonitor(interval=30.0)
        elapsed = time.perf_counter() - t0
        await stop_task

        assert report.cycles_completed >= 1
        assert report.stopped_gracefully is True
        assert elapsed < 2.0
        assert iq.get_uptime(endpoint_name="Async API").uptime_percentage == 100.0

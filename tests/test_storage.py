"""Tests for SQLite persistence, migrations, uptime calculation, and retention cleanup."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from endpointiq import (
    EndpointConfig,
    HealthStatus,
    HistoryStore,
    HttpMethod,
)
from endpointiq.models import CheckResult, ErrorCategory, TimingMetrics
from endpointiq.storage.migrations import LATEST_SCHEMA_VERSION


def _make_check(
    name: str,
    *,
    status: HealthStatus = HealthStatus.HEALTHY,
    status_code: int | None = 200,
    req_ms: float = 20.0,
    timestamp: datetime | None = None,
    url: str = "https://api.example.com/users?api_key=secret123",
) -> CheckResult:
    res = CheckResult(
        name=name,
        url=url,
        method=HttpMethod.GET,
        expected_status=[200],
        status_code=status_code,
        status=status,
        response_time=req_ms,
        timing=TimingMetrics(
            request_duration_ms=req_ms,
            server_reported_ms=5.0 if status_code else None,
            total_observed_ms=req_ms + 1.0,
        ),
        timestamp=timestamp or datetime.now(timezone.utc),
        headers={"Authorization": "Bearer should-never-persist"},
        error="Timeout" if status == HealthStatus.UNHEALTHY else None,
        error_type=ErrorCategory.TIMEOUT if status == HealthStatus.UNHEALTHY else None,
        is_slow=status == HealthStatus.DEGRADED,
    )
    res.set_response_payload(b'{"secret":"should_not_persist"}', '{"secret":"should_not_persist"}')
    return res


def test_storage_crud_uptime_stats_and_no_sensitive_body_leak(tmp_path: Path) -> None:
    db_file = tmp_path / "history.db"
    now = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)

    with HistoryStore(db_file) as store:
        store.save_endpoint(
            EndpointConfig(
                name="Users API",
                url="https://api.example.com/users?token=topsecret",
            )
        )
        store.save_results(
            [
                _make_check("Users API", status=HealthStatus.HEALTHY, req_ms=15.0, timestamp=now),
                _make_check(
                    "Users API",
                    status=HealthStatus.DEGRADED,
                    req_ms=120.0,
                    timestamp=now + timedelta(seconds=10),
                ),
                _make_check(
                    "Users API",
                    status=HealthStatus.UNHEALTHY,
                    status_code=None,
                    req_ms=5000.0,
                    timestamp=now + timedelta(seconds=20),
                ),
                _make_check(
                    "Orders API",
                    status=HealthStatus.HEALTHY,
                    req_ms=25.0,
                    timestamp=now + timedelta(seconds=30),
                ),
            ]
        )

        history = store.get_endpoint_history("Users API")
        assert len(history) == 3
        assert history[0].status == HealthStatus.UNHEALTHY

        uptime = store.calculate_uptime(endpoint_name="Users API")
        assert uptime.total_checks == 3
        assert uptime.up_checks == 2
        assert uptime.uptime_percentage == 66.67

        perf = store.get_performance_stats(endpoint_name="Users API", slow_threshold_ms=100.0)
        assert perf.total_checks == 3
        assert perf.slow_count == 1
        assert perf.request_duration is not None
        assert perf.request_duration.sample_count == 2  # excludes timeout with status_code=None
        assert perf.request_duration.avg_ms == 67.5

    # Inspect raw SQLite directly to verify schema version and zero leaked secrets/bodies
    raw_conn = sqlite3.connect(db_file)
    try:
        version = raw_conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0]
        assert version == LATEST_SCHEMA_VERSION
        dumped = "\n".join(raw_conn.iterdump())
        assert "should_not_persist" not in dumped
        assert "should-never-persist" not in dumped
        assert "secret123" not in dumped
        assert "topsecret" not in dumped
    finally:
        raw_conn.close()


def test_storage_retention_cleanup(tmp_path: Path) -> None:
    db_file = tmp_path / "cleanup.db"
    now = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
    old_ts = now - timedelta(days=45)
    recent_ts = now - timedelta(days=2)

    with HistoryStore(db_file) as store:
        store.save_result(_make_check("Old API", timestamp=old_ts))
        store.save_result(_make_check("Recent API", timestamp=recent_ts))

        deleted = store.cleanup_old_records(retention_days=30, now=now)
        assert deleted == 1

        remaining = store.get_history()
        assert len(remaining) == 1
        assert remaining[0].name == "Recent API"

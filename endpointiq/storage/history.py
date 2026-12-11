"""High-level monitoring history, uptime calculation, and retention management."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from endpointiq.config import EndpointConfig
from endpointiq.core.analyzer import PerformanceAnalyzer, PerformanceSummary
from endpointiq.models import (
    CheckResult,
    ErrorCategory,
    HealthStatus,
    HttpMethod,
    TimingMetrics,
)
from endpointiq.security import redact_url
from endpointiq.storage.database import SQLiteDatabase


class UptimeStats(BaseModel):
    """Historical uptime metrics computed from persisted monitoring checks."""

    endpoint_name: str | None = None
    total_checks: int = Field(ge=0)
    up_checks: int = Field(ge=0)
    healthy_checks: int = Field(ge=0)
    degraded_checks: int = Field(ge=0)
    unhealthy_checks: int = Field(ge=0)
    uptime_percentage: float = Field(ge=0.0, le=100.0)


class MonitoringEventRecord(BaseModel):
    """Persisted state transition or alert event record."""

    endpoint_name: str
    event_type: str
    previous_status: str | None = None
    new_status: str
    message: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def _to_iso_utc(dt: datetime) -> str:
    dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return dt.isoformat()


def _from_iso_utc(raw: str) -> datetime:
    parsed = datetime.fromisoformat(raw)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _row_to_check_result(row: Any) -> CheckResult:
    expected_codes = json.loads(row["expected_status_json"])
    validation_errors = json.loads(row["validation_errors_json"])
    req_ms = float(row["request_duration_ms"])
    server_ms = float(row["server_reported_ms"]) if row["server_reported_ms"] is not None else None
    obs_ms = float(row["total_observed_ms"])

    return CheckResult(
        name=row["endpoint_name"],
        url=row["url"],
        method=HttpMethod(row["method"]),
        expected_status=[int(c) for c in expected_codes],
        status_code=row["status_code"],
        status=HealthStatus(row["health_status"]),
        response_time=req_ms,
        timing=TimingMetrics(
            request_duration_ms=req_ms,
            server_reported_ms=server_ms,
            total_observed_ms=obs_ms,
        ),
        timestamp=_from_iso_utc(row["checked_at"]),
        error=row["error_message"],
        error_type=ErrorCategory(row["error_type"]) if row["error_type"] else None,
        validation_errors=[str(err) for err in validation_errors],
        attempts=int(row["attempts"]),
        is_slow=bool(row["is_slow"]),
        redirect_count=int(row["redirect_count"]),
    )


class HistoryStore:
    """SQLite-backed store for check results, uptime calculations, and retention cleanup."""

    def __init__(self, db_path: str | Path = "./endpointiq.db") -> None:
        self._db = SQLiteDatabase(db_path)

    @property
    def db_path(self) -> str:
        """Return underlying database location."""
        return self._db.path

    def save_endpoint(self, endpoint: EndpointConfig) -> None:
        """Insert or update endpoint metadata (without sensitive headers or bodies)."""
        now_iso = _to_iso_utc(datetime.now(timezone.utc))
        expected_json = json.dumps(endpoint.expected_status_codes)
        safe_url = redact_url(endpoint.url)

        self._db.execute(
            """
            INSERT INTO endpoints (name, url, method, expected_status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                url = excluded.url,
                method = excluded.method,
                expected_status = excluded.expected_status,
                updated_at = excluded.updated_at
            """,
            (
                endpoint.name,
                safe_url,
                endpoint.method.value,
                expected_json,
                now_iso,
                now_iso,
            ),
        )

    def save_result(self, result: CheckResult) -> int:
        """Persist a single CheckResult (excluding headers and response bodies)."""
        cursor = self._db.execute(
            """
            INSERT INTO check_results (
                endpoint_name, url, method, expected_status_json, status_code,
                health_status, request_duration_ms, server_reported_ms, total_observed_ms,
                error_type, error_message, validation_errors_json, is_slow,
                attempts, redirect_count, checked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result.name,
                redact_url(result.url),
                result.method.value,
                json.dumps(result.expected_status),
                result.status_code,
                result.status.value,
                result.timing.request_duration_ms,
                result.timing.server_reported_ms,
                result.timing.total_observed_ms,
                result.error_type.value if result.error_type else None,
                result.error,
                json.dumps(result.validation_errors),
                1 if result.is_slow else 0,
                result.attempts,
                result.redirect_count,
                _to_iso_utc(result.timestamp),
            ),
        )
        return int(cursor.lastrowid or 0)

    def save_results(self, results: Sequence[CheckResult]) -> int:
        """Persist a batch of CheckResult objects in one atomic transaction."""
        if not results:
            return 0
        rows = [
            (
                r.name,
                redact_url(r.url),
                r.method.value,
                json.dumps(r.expected_status),
                r.status_code,
                r.status.value,
                r.timing.request_duration_ms,
                r.timing.server_reported_ms,
                r.timing.total_observed_ms,
                r.error_type.value if r.error_type else None,
                r.error,
                json.dumps(r.validation_errors),
                1 if r.is_slow else 0,
                r.attempts,
                r.redirect_count,
                _to_iso_utc(r.timestamp),
            )
            for r in results
        ]
        self._db.executemany(
            """
            INSERT INTO check_results (
                endpoint_name, url, method, expected_status_json, status_code,
                health_status, request_duration_ms, server_reported_ms, total_observed_ms,
                error_type, error_message, validation_errors_json, is_slow,
                attempts, redirect_count, checked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        return len(rows)

    def save_event(self, event: MonitoringEventRecord) -> int:
        """Persist a monitoring state-transition event."""
        cursor = self._db.execute(
            """
            INSERT INTO monitoring_events (
                endpoint_name, event_type, previous_status, new_status, message, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                event.endpoint_name,
                event.event_type,
                event.previous_status,
                event.new_status,
                event.message,
                _to_iso_utc(event.created_at),
            ),
        )
        return int(cursor.lastrowid or 0)

    def get_history(
        self,
        *,
        endpoint_name: str | None = None,
        limit: int | None = 100,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        status: HealthStatus | None = None,
    ) -> list[CheckResult]:
        """Query persisted check results ordered newest-first."""
        clauses: list[str] = []
        params: list[Any] = []

        if endpoint_name is not None:
            clauses.append("endpoint_name = ?")
            params.append(endpoint_name)
        if start_time is not None:
            clauses.append("checked_at >= ?")
            params.append(_to_iso_utc(start_time))
        if end_time is not None:
            clauses.append("checked_at <= ?")
            params.append(_to_iso_utc(end_time))
        if status is not None:
            clauses.append("health_status = ?")
            params.append(status.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        limit_sql = "LIMIT ?" if limit is not None else ""
        if limit is not None:
            params.append(limit)

        rows = self._db.fetchall(
            f"""
            SELECT * FROM check_results
            {where_sql}
            ORDER BY checked_at DESC, id DESC
            {limit_sql}
            """,
            params,
        )
        return [_row_to_check_result(row) for row in rows]

    def get_endpoint_history(
        self,
        endpoint_name: str,
        *,
        limit: int | None = 100,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> list[CheckResult]:
        """Return monitoring history for a specific endpoint."""
        return self.get_history(
            endpoint_name=endpoint_name,
            limit=limit,
            start_time=start_time,
            end_time=end_time,
        )

    def calculate_uptime(
        self,
        *,
        endpoint_name: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> UptimeStats:
        """Compute historical uptime percentage from stored checks."""
        clauses: list[str] = []
        params: list[Any] = []
        if endpoint_name is not None:
            clauses.append("endpoint_name = ?")
            params.append(endpoint_name)
        if start_time is not None:
            clauses.append("checked_at >= ?")
            params.append(_to_iso_utc(start_time))
        if end_time is not None:
            clauses.append("checked_at <= ?")
            params.append(_to_iso_utc(end_time))

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        row = self._db.fetchone(
            f"""
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN health_status = 'healthy' THEN 1 ELSE 0 END) AS healthy,
                SUM(CASE WHEN health_status = 'degraded' THEN 1 ELSE 0 END) AS degraded,
                SUM(CASE WHEN health_status = 'unhealthy' THEN 1 ELSE 0 END) AS unhealthy
            FROM check_results
            {where_sql}
            """,
            params,
        )

        total = int(row["total"]) if row and row["total"] else 0
        healthy = int(row["healthy"] or 0) if row else 0
        degraded = int(row["degraded"] or 0) if row else 0
        unhealthy = int(row["unhealthy"] or 0) if row else 0
        up_checks = healthy + degraded
        uptime_pct = round((up_checks / total) * 100.0, 2) if total > 0 else 0.0

        return UptimeStats(
            endpoint_name=endpoint_name,
            total_checks=total,
            up_checks=up_checks,
            healthy_checks=healthy,
            degraded_checks=degraded,
            unhealthy_checks=unhealthy,
            uptime_percentage=uptime_pct,
        )

    def get_performance_stats(
        self,
        *,
        endpoint_name: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        slow_threshold_ms: float = 1000.0,
    ) -> PerformanceSummary:
        """Compute percentile and availability stats over stored monitoring history."""
        records = self.get_history(
            endpoint_name=endpoint_name,
            limit=None,
            start_time=start_time,
            end_time=end_time,
        )
        analyzer = PerformanceAnalyzer(slow_threshold_ms=slow_threshold_ms)
        return analyzer.analyze(
            records,
            endpoint_name=endpoint_name,
            slow_threshold_ms=slow_threshold_ms,
        )

    def get_events(
        self,
        *,
        endpoint_name: str | None = None,
        limit: int = 100,
    ) -> list[MonitoringEventRecord]:
        """Retrieve recorded monitoring transition events."""
        params: list[Any] = []
        where_sql = ""
        if endpoint_name is not None:
            where_sql = "WHERE endpoint_name = ?"
            params.append(endpoint_name)
        params.append(limit)

        rows = self._db.fetchall(
            f"""
            SELECT * FROM monitoring_events
            {where_sql}
            ORDER BY created_at DESC, id DESC
            LIMIT ?
            """,
            params,
        )
        return [
            MonitoringEventRecord(
                endpoint_name=row["endpoint_name"],
                event_type=row["event_type"],
                previous_status=row["previous_status"],
                new_status=row["new_status"],
                message=row["message"],
                created_at=_from_iso_utc(row["created_at"]),
            )
            for row in rows
        ]

    def cleanup_old_records(
        self,
        retention_days: int = 30,
        *,
        now: datetime | None = None,
    ) -> int:
        """Delete check results and events older than `retention_days`. Return rows removed."""
        if retention_days < 0:
            raise ValueError("retention_days must be non-negative.")
        ref_now = now or datetime.now(timezone.utc)
        cutoff_iso = _to_iso_utc(ref_now - timedelta(days=retention_days))

        with self._db.transaction() as conn:
            cur_results = conn.execute(
                "DELETE FROM check_results WHERE checked_at < ?",
                (cutoff_iso,),
            )
            cur_events = conn.execute(
                "DELETE FROM monitoring_events WHERE created_at < ?",
                (cutoff_iso,),
            )
            return int((cur_results.rowcount or 0) + (cur_events.rowcount or 0))

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._db.close()

    def __enter__(self) -> HistoryStore:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()

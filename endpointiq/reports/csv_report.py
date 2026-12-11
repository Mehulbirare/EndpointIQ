"""CSV report generation with uptime and per-endpoint performance statistics."""

from __future__ import annotations

import csv
import io
from collections.abc import Sequence
from pathlib import Path

from endpointiq.core.analyzer import PerformanceAnalyzer
from endpointiq.models import CheckResult
from endpointiq.security import redact_url

CSV_COLUMNS: tuple[str, ...] = (
    "endpoint_name",
    "url",
    "method",
    "expected_status",
    "status_code",
    "health_status",
    "response_time_ms",
    "server_reported_ms",
    "total_observed_ms",
    "timestamp",
    "error_type",
    "error",
    "uptime_percentage",
    "avg_ms",
    "min_ms",
    "max_ms",
    "p50_ms",
    "p95_ms",
    "p99_ms",
    "is_slow",
    "attempts",
)


def _csv_safe(value: str) -> str:
    # Neutralize potential spreadsheet formula injection in untrusted error/name strings.
    if value and value[0] in ("=", "+", "-", "@"):
        return "'" + value
    return value


def generate_csv_report(
    results: Sequence[CheckResult],
    *,
    output_path: str | Path | None = None,
    slow_threshold_ms: float = 1000.0,
) -> str:
    """Serialize monitoring/check results and endpoint performance stats to CSV."""
    analyzer = PerformanceAnalyzer(slow_threshold_ms=slow_threshold_ms)
    by_endpoint = analyzer.analyze_by_endpoint(results, slow_threshold_ms=slow_threshold_ms)

    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()

    for res in results:
        summary = by_endpoint.get(res.name)
        req_stats = summary.request_duration if summary else None
        error_text = res.error or "; ".join(res.validation_errors)

        writer.writerow(
            {
                "endpoint_name": _csv_safe(res.name),
                "url": redact_url(res.url),
                "method": res.method.value,
                "expected_status": "|".join(str(code) for code in res.expected_status),
                "status_code": res.status_code if res.status_code is not None else "",
                "health_status": res.status.value,
                "response_time_ms": res.response_time,
                "server_reported_ms": (
                    res.timing.server_reported_ms
                    if res.timing.server_reported_ms is not None
                    else ""
                ),
                "total_observed_ms": res.timing.total_observed_ms,
                "timestamp": res.timestamp.isoformat(),
                "error_type": res.error_type.value if res.error_type else "",
                "error": _csv_safe(error_text),
                "uptime_percentage": summary.uptime_percentage if summary else "",
                "avg_ms": req_stats.avg_ms if req_stats else "",
                "min_ms": req_stats.min_ms if req_stats else "",
                "max_ms": req_stats.max_ms if req_stats else "",
                "p50_ms": req_stats.p50_ms if req_stats else "",
                "p95_ms": req_stats.p95_ms if req_stats else "",
                "p99_ms": req_stats.p99_ms if req_stats else "",
                "is_slow": res.is_slow,
                "attempts": res.attempts,
            }
        )

    rendered = buffer.getvalue()
    if output_path is not None:
        target = Path(output_path)
        if target.parent and not target.parent.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8")
    return rendered

"""JSON report generation with uptime and percentile performance statistics."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from endpointiq.core.analyzer import PerformanceAnalyzer
from endpointiq.models import CheckResult
from endpointiq.security import redact_url


def build_report_data(
    results: Sequence[CheckResult],
    *,
    slow_threshold_ms: float = 1000.0,
) -> dict[str, Any]:
    """Build structured report dictionary containing summary, stats, and check records."""
    analyzer = PerformanceAnalyzer(slow_threshold_ms=slow_threshold_ms)
    overall = analyzer.analyze(results, slow_threshold_ms=slow_threshold_ms)
    by_endpoint = analyzer.analyze_by_endpoint(results, slow_threshold_ms=slow_threshold_ms)

    serialized_results: list[dict[str, Any]] = []
    for res in results:
        ep_summary = by_endpoint.get(res.name)
        serialized_results.append(
            {
                "name": res.name,
                "url": redact_url(res.url),
                "method": res.method.value,
                "expected_status": res.expected_status,
                "status_code": res.status_code,
                "health_status": res.status.value,
                "response_time_ms": res.response_time,
                "server_reported_ms": res.timing.server_reported_ms,
                "total_observed_ms": res.timing.total_observed_ms,
                "timestamp": res.timestamp.isoformat(),
                "error_type": res.error_type.value if res.error_type else None,
                "error": res.error,
                "validation_errors": list(res.validation_errors),
                "uptime_percentage": ep_summary.uptime_percentage if ep_summary else 0.0,
                "is_slow": res.is_slow,
                "attempts": res.attempts,
            }
        )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": overall.model_dump(mode="json"),
        "endpoints": {
            name: summary.model_dump(mode="json") for name, summary in by_endpoint.items()
        },
        "results": serialized_results,
    }


def generate_json_report(
    results: Sequence[CheckResult],
    *,
    output_path: str | Path | None = None,
    slow_threshold_ms: float = 1000.0,
    indent: int = 2,
) -> str:
    """Serialize monitoring/check results and analytics to JSON, optionally saving to disk."""
    data = build_report_data(results, slow_threshold_ms=slow_threshold_ms)
    rendered = json.dumps(data, indent=indent)
    if output_path is not None:
        target = Path(output_path)
        if target.parent and not target.parent.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered + "\n", encoding="utf-8")
    return rendered

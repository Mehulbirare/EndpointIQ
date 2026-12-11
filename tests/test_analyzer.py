"""Tests for PerformanceAnalyzer percentile statistics, slow detection, and period comparison."""

from __future__ import annotations

import pytest

from endpointiq.core.analyzer import PerformanceAnalyzer, calculate_percentile
from endpointiq.models import CheckResult, ErrorCategory, HealthStatus, HttpMethod, TimingMetrics


def _make_result(
    name: str,
    req_ms: float,
    *,
    server_ms: float | None = None,
    observed_ms: float | None = None,
    status: HealthStatus = HealthStatus.HEALTHY,
    status_code: int | None = 200,
    is_slow: bool = False,
) -> CheckResult:
    return CheckResult(
        name=name,
        url="https://api.example.com/resource",
        method=HttpMethod.GET,
        expected_status=[200],
        status_code=status_code,
        status=status,
        response_time=req_ms,
        timing=TimingMetrics(
            request_duration_ms=req_ms,
            server_reported_ms=server_ms,
            total_observed_ms=observed_ms if observed_ms is not None else req_ms + 2.0,
        ),
        is_slow=is_slow,
        error_type=ErrorCategory.CONNECTION_ERROR if status_code is None else None,
    )


def test_calculate_percentile_edge_cases() -> None:
    assert calculate_percentile([], 50) is None
    assert calculate_percentile([42.0], 99) == 42.0
    assert calculate_percentile([10.0, 20.0, 30.0], 50) == 20.0
    assert calculate_percentile([10.0, 20.0], 50) == 15.0
    with pytest.raises(ValueError):
        calculate_percentile([1.0], 101.0)


def test_analyzer_separates_timing_dimensions_and_excludes_non_http_failures() -> None:
    samples = [
        _make_result("Users API", 10.0, server_ms=4.0, observed_ms=12.0),
        _make_result("Users API", 20.0, server_ms=8.0, observed_ms=25.0),
        _make_result("Users API", 30.0, server_ms=None, observed_ms=34.0),
        _make_result("Users API", 40.0, server_ms=None, observed_ms=45.0),
        _make_result(
            "Users API",
            100.0,
            server_ms=40.0,
            observed_ms=110.0,
            status=HealthStatus.DEGRADED,
            is_slow=True,
        ),
        # DNS/connection failure with no HTTP status must not pollute HTTP min/avg latency
        _make_result(
            "Users API",
            0.2,
            observed_ms=0.2,
            status=HealthStatus.UNHEALTHY,
            status_code=None,
        ),
    ]

    analyzer = PerformanceAnalyzer(slow_threshold_ms=80.0)
    summary = analyzer.analyze(samples, endpoint_name="Users API")

    assert summary.total_checks == 6
    assert summary.healthy_checks == 4
    assert summary.degraded_checks == 1
    assert summary.unhealthy_checks == 1
    assert summary.uptime_percentage == 83.33
    assert summary.slow_count == 1

    assert summary.request_duration is not None
    assert summary.request_duration.sample_count == 5
    assert summary.request_duration.min_ms == 10.0
    assert summary.request_duration.max_ms == 100.0
    assert summary.request_duration.avg_ms == 40.0
    assert summary.request_duration.p50_ms == 30.0
    assert summary.request_duration.p95_ms == 88.0

    # Server timing only covers the 3 responses that reported Server-Timing / X-Response-Time
    assert summary.server_reported is not None
    assert summary.server_reported.sample_count == 3
    assert summary.server_reported.avg_ms == 17.333

    # Total observed includes all 6 check lifecycles
    assert summary.total_observed is not None
    assert summary.total_observed.sample_count == 6


def test_detect_slow_endpoints_and_compare_periods() -> None:
    baseline = [
        _make_result("Orders API", 50.0),
        _make_result("Orders API", 60.0),
        _make_result("Fast API", 10.0),
    ]
    current = [
        _make_result("Orders API", 120.0, status=HealthStatus.DEGRADED, is_slow=True),
        _make_result("Orders API", 140.0, status=HealthStatus.DEGRADED, is_slow=True),
        _make_result("Fast API", 12.0),
    ]

    analyzer = PerformanceAnalyzer(slow_threshold_ms=100.0)
    slow_list = analyzer.detect_slow_endpoints(current)
    assert len(slow_list) == 1
    assert slow_list[0].endpoint_name == "Orders API"
    assert slow_list[0].slow_checks == 2

    comparison = analyzer.compare_periods(
        baseline,
        current,
        endpoint_name="Orders API",
        regression_threshold_pct=25.0,
    )
    assert comparison.is_regression is True
    assert comparison.avg_delta_ms == 75.0
    assert comparison.avg_change_pct is not None and comparison.avg_change_pct > 100.0
    assert len(comparison.regression_reasons) >= 1

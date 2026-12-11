"""API performance analysis engine with percentiles, slow detection, and period comparison."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Sequence

from pydantic import BaseModel, Field

from endpointiq.models import CheckResult, HealthStatus


def calculate_percentile(values: Sequence[float], percentile: float) -> float | None:
    """Compute linear-interpolated percentile (0..100) for a sequence of numeric values."""
    if not 0.0 <= percentile <= 100.0:
        raise ValueError(f"Percentile must be between 0 and 100, got {percentile}.")
    if not values:
        return None
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return round(ordered[0], 3)

    index = (percentile / 100.0) * (len(ordered) - 1)
    lower = math.floor(index)
    upper = math.ceil(index)
    if lower == upper:
        return round(ordered[lower], 3)
    fraction = index - lower
    interpolated = ordered[lower] + (ordered[upper] - ordered[lower]) * fraction
    return round(interpolated, 3)


def compute_timing_stats(values: Sequence[float]) -> TimingStats | None:
    """Summarize numeric latency samples into min/avg/max/p50/p95/p99."""
    if not values:
        return None
    floats = [float(v) for v in values]
    avg = sum(floats) / len(floats)
    return TimingStats(
        sample_count=len(floats),
        avg_ms=round(avg, 3),
        min_ms=round(min(floats), 3),
        max_ms=round(max(floats), 3),
        p50_ms=calculate_percentile(floats, 50.0) or 0.0,
        p95_ms=calculate_percentile(floats, 95.0) or 0.0,
        p99_ms=calculate_percentile(floats, 99.0) or 0.0,
    )


class TimingStats(BaseModel):
    """Summary statistics for a single timing metric dimension in milliseconds."""

    sample_count: int = Field(ge=1)
    avg_ms: float = Field(ge=0.0)
    min_ms: float = Field(ge=0.0)
    max_ms: float = Field(ge=0.0)
    p50_ms: float = Field(ge=0.0)
    p95_ms: float = Field(ge=0.0)
    p99_ms: float = Field(ge=0.0)


class PerformanceSummary(BaseModel):
    """Comprehensive performance and availability metrics for one or more endpoints."""

    endpoint_name: str | None = None
    total_checks: int = Field(ge=0)
    healthy_checks: int = Field(ge=0)
    degraded_checks: int = Field(ge=0)
    unhealthy_checks: int = Field(ge=0)
    uptime_percentage: float = Field(ge=0.0, le=100.0)
    slow_count: int = Field(ge=0)
    slow_threshold_ms: float = Field(gt=0.0)
    request_duration: TimingStats | None = None
    server_reported: TimingStats | None = None
    total_observed: TimingStats | None = None

    @property
    def avg_ms(self) -> float | None:
        return self.request_duration.avg_ms if self.request_duration else None

    @property
    def min_ms(self) -> float | None:
        return self.request_duration.min_ms if self.request_duration else None

    @property
    def max_ms(self) -> float | None:
        return self.request_duration.max_ms if self.request_duration else None

    @property
    def p50_ms(self) -> float | None:
        return self.request_duration.p50_ms if self.request_duration else None

    @property
    def p95_ms(self) -> float | None:
        return self.request_duration.p95_ms if self.request_duration else None

    @property
    def p99_ms(self) -> float | None:
        return self.request_duration.p99_ms if self.request_duration else None


class SlowEndpointReport(BaseModel):
    """Details about an endpoint exceeding configured response-time thresholds."""

    endpoint_name: str
    avg_ms: float
    p95_ms: float
    max_ms: float
    threshold_ms: float
    slow_checks: int
    total_checks: int


class PeriodComparison(BaseModel):
    """Comparison of API performance and availability between two time periods."""

    endpoint_name: str | None = None
    baseline: PerformanceSummary
    current: PerformanceSummary
    avg_delta_ms: float | None = None
    avg_change_pct: float | None = None
    p95_delta_ms: float | None = None
    p95_change_pct: float | None = None
    p99_delta_ms: float | None = None
    uptime_delta_pct: float = 0.0
    is_regression: bool = False
    regression_reasons: list[str] = Field(default_factory=list)


class PerformanceAnalyzer:
    """Analyzes CheckResult collections into percentiles, slow detections, and comparisons."""

    def __init__(self, slow_threshold_ms: float = 1000.0) -> None:
        if slow_threshold_ms <= 0:
            raise ValueError("slow_threshold_ms must be greater than 0.")
        self._slow_threshold_ms = slow_threshold_ms

    def analyze(
        self,
        results: Sequence[CheckResult],
        *,
        endpoint_name: str | None = None,
        slow_threshold_ms: float | None = None,
    ) -> PerformanceSummary:
        """Compute availability and separate request/server/total timing stats."""
        threshold = slow_threshold_ms if slow_threshold_ms is not None else self._slow_threshold_ms
        filtered = (
            [r for r in results if r.name == endpoint_name]
            if endpoint_name is not None
            else list(results)
        )

        total = len(filtered)
        if total == 0:
            return PerformanceSummary(
                endpoint_name=endpoint_name,
                total_checks=0,
                healthy_checks=0,
                degraded_checks=0,
                unhealthy_checks=0,
                uptime_percentage=0.0,
                slow_count=0,
                slow_threshold_ms=threshold,
            )

        healthy = sum(1 for r in filtered if r.status == HealthStatus.HEALTHY)
        degraded = sum(1 for r in filtered if r.status == HealthStatus.DEGRADED)
        unhealthy = sum(1 for r in filtered if r.status == HealthStatus.UNHEALTHY)
        up_count = healthy + degraded
        uptime_pct = round((up_count / total) * 100.0, 2)

        # Only HTTP checks that actually completed a request-response exchange contribute to HTTP
        # latency stats so connection/DNS failures don't distort latency percentiles.
        http_completed = [r for r in filtered if r.status_code is not None]
        request_durations = [r.timing.request_duration_ms for r in http_completed]
        server_timings = [
            r.timing.server_reported_ms
            for r in http_completed
            if r.timing.server_reported_ms is not None
        ]
        observed_durations = [r.timing.total_observed_ms for r in filtered]

        slow_count = sum(
            1 for r in http_completed if r.timing.request_duration_ms > threshold or r.is_slow
        )

        return PerformanceSummary(
            endpoint_name=endpoint_name,
            total_checks=total,
            healthy_checks=healthy,
            degraded_checks=degraded,
            unhealthy_checks=unhealthy,
            uptime_percentage=uptime_pct,
            slow_count=slow_count,
            slow_threshold_ms=threshold,
            request_duration=compute_timing_stats(request_durations),
            server_reported=compute_timing_stats(server_timings),
            total_observed=compute_timing_stats(observed_durations),
        )

    def analyze_by_endpoint(
        self,
        results: Sequence[CheckResult],
        *,
        slow_threshold_ms: float | None = None,
    ) -> dict[str, PerformanceSummary]:
        """Group results by endpoint name and summarize each endpoint independently."""
        grouped: dict[str, list[CheckResult]] = defaultdict(list)
        for item in results:
            grouped[item.name].append(item)

        return {
            name: self.analyze(
                items,
                endpoint_name=name,
                slow_threshold_ms=slow_threshold_ms,
            )
            for name, items in grouped.items()
        }

    def detect_slow_endpoints(
        self,
        results: Sequence[CheckResult],
        *,
        threshold_ms: float | None = None,
    ) -> list[SlowEndpointReport]:
        """Identify endpoints whose average, p95, or slow-check count exceeds threshold."""
        threshold = threshold_ms if threshold_ms is not None else self._slow_threshold_ms
        summaries = self.analyze_by_endpoint(results, slow_threshold_ms=threshold)
        slow_reports: list[SlowEndpointReport] = []

        for name, summary in summaries.items():
            if summary.request_duration is None:
                continue
            if (
                summary.slow_count > 0
                or summary.request_duration.avg_ms > threshold
                or summary.request_duration.p95_ms > threshold
            ):
                slow_reports.append(
                    SlowEndpointReport(
                        endpoint_name=name,
                        avg_ms=summary.request_duration.avg_ms,
                        p95_ms=summary.request_duration.p95_ms,
                        max_ms=summary.request_duration.max_ms,
                        threshold_ms=threshold,
                        slow_checks=summary.slow_count,
                        total_checks=summary.total_checks,
                    )
                )

        slow_reports.sort(key=lambda item: item.p95_ms, reverse=True)
        return slow_reports

    def compare_periods(
        self,
        baseline_results: Sequence[CheckResult],
        current_results: Sequence[CheckResult],
        *,
        endpoint_name: str | None = None,
        slow_threshold_ms: float | None = None,
        regression_threshold_pct: float = 20.0,
        uptime_drop_threshold_pct: float = 1.0,
    ) -> PeriodComparison:
        """Compare baseline and current check results to detect latency or uptime regressions."""
        baseline = self.analyze(
            baseline_results,
            endpoint_name=endpoint_name,
            slow_threshold_ms=slow_threshold_ms,
        )
        current = self.analyze(
            current_results,
            endpoint_name=endpoint_name,
            slow_threshold_ms=slow_threshold_ms,
        )

        reasons: list[str] = []
        avg_delta: float | None = None
        avg_pct: float | None = None
        p95_delta: float | None = None
        p95_pct: float | None = None
        p99_delta: float | None = None

        if baseline.request_duration and current.request_duration:
            b_avg = baseline.request_duration.avg_ms
            c_avg = current.request_duration.avg_ms
            avg_delta = round(c_avg - b_avg, 3)
            if b_avg > 0:
                avg_pct = round(((c_avg - b_avg) / b_avg) * 100.0, 2)
                if avg_pct >= regression_threshold_pct:
                    reasons.append(
                        f"Average latency increased by {avg_pct:.1f}% "
                        f"({b_avg:.2f}ms -> {c_avg:.2f}ms)."
                    )

            b_p95 = baseline.request_duration.p95_ms
            c_p95 = current.request_duration.p95_ms
            p95_delta = round(c_p95 - b_p95, 3)
            if b_p95 > 0:
                p95_pct = round(((c_p95 - b_p95) / b_p95) * 100.0, 2)
                if p95_pct >= regression_threshold_pct:
                    reasons.append(
                        f"P95 latency increased by {p95_pct:.1f}% ({b_p95:.2f}ms -> {c_p95:.2f}ms)."
                    )

            p99_delta = round(
                current.request_duration.p99_ms - baseline.request_duration.p99_ms,
                3,
            )

        uptime_delta = round(current.uptime_percentage - baseline.uptime_percentage, 2)
        if (
            baseline.total_checks > 0
            and current.total_checks > 0
            and -uptime_delta >= uptime_drop_threshold_pct
        ):
            reasons.append(
                f"Uptime dropped by {-uptime_delta:.2f}% "
                f"({baseline.uptime_percentage:.2f}% -> {current.uptime_percentage:.2f}%)."
            )

        return PeriodComparison(
            endpoint_name=endpoint_name,
            baseline=baseline,
            current=current,
            avg_delta_ms=avg_delta,
            avg_change_pct=avg_pct,
            p95_delta_ms=p95_delta,
            p95_change_pct=p95_pct,
            p99_delta_ms=p99_delta,
            uptime_delta_pct=uptime_delta,
            is_regression=len(reasons) > 0,
            regression_reasons=reasons,
        )

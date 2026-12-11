"""API health-checking engine with sync/async execution, retries, and error taxonomy."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor

from endpointiq.config import EndpointConfig, MonitoringConfig, PerformanceConfig
from endpointiq.core.client import (
    AsyncHttpClient,
    HttpResponseData,
    SyncHttpClient,
    classify_request_exception,
)
from endpointiq.exceptions import ConfigurationError
from endpointiq.models import (
    CheckResult,
    ErrorCategory,
    HealthStatus,
    HttpMethod,
    TimingMetrics,
)
from endpointiq.security import redact_text, redact_url

IDEMPOTENT_METHODS: frozenset[HttpMethod] = frozenset(
    {HttpMethod.GET, HttpMethod.PUT, HttpMethod.DELETE}
)


def _is_retry_allowed(endpoint: EndpointConfig, monitoring: MonitoringConfig) -> bool:
    if endpoint.method in IDEMPOTENT_METHODS:
        return True
    return endpoint.retry_non_idempotent or monitoring.retry_non_idempotent


def _effective_retries(endpoint: EndpointConfig, monitoring: MonitoringConfig) -> int:
    configured = endpoint.retries if endpoint.retries is not None else monitoring.retries
    if configured <= 0:
        return 0
    return configured if _is_retry_allowed(endpoint, monitoring) else 0


def _compute_backoff(monitoring: MonitoringConfig, attempt_index: int) -> float:
    return monitoring.retry_delay * (monitoring.retry_backoff**attempt_index)


def _should_retry_response(status_code: int, expected_codes: list[int]) -> bool:
    return status_code not in expected_codes and status_code >= 500


def _should_retry_category(category: ErrorCategory) -> bool:
    return category in (
        ErrorCategory.CONNECTION_ERROR,
        ErrorCategory.TIMEOUT,
        ErrorCategory.DNS_ERROR,
    )


def _build_result_from_response(
    endpoint: EndpointConfig,
    response: HttpResponseData,
    *,
    attempts: int,
    total_observed_ms: float,
    slow_threshold_ms: float,
) -> CheckResult:
    expected = endpoint.expected_status_codes
    status_matched = response.status_code in expected
    request_ms = round(response.request_duration_ms, 3)
    observed_ms = round(total_observed_ms, 3)
    server_ms = (
        round(response.server_reported_ms, 3) if response.server_reported_ms is not None else None
    )
    is_slow = request_ms > slow_threshold_ms

    error_msg: str | None = None
    error_type: ErrorCategory | None = None
    if not status_matched:
        health_status = HealthStatus.UNHEALTHY
        error_type = ErrorCategory.HTTP_ERROR
        expected_str = ", ".join(str(code) for code in expected)
        error_msg = f"Expected HTTP status [{expected_str}], got {response.status_code}."
    elif is_slow:
        health_status = HealthStatus.DEGRADED
    else:
        health_status = HealthStatus.HEALTHY

    result = CheckResult(
        name=endpoint.name,
        url=redact_url(endpoint.url),
        method=endpoint.method,
        expected_status=expected,
        status_code=response.status_code,
        status=health_status,
        response_time=request_ms,
        timing=TimingMetrics(
            request_duration_ms=request_ms,
            server_reported_ms=server_ms,
            total_observed_ms=observed_ms,
        ),
        headers=response.headers,
        error=error_msg,
        error_type=error_type,
        attempts=attempts,
        is_slow=is_slow,
        redirect_count=response.redirect_count,
    )
    result.set_response_payload(response.body, response.text)

    if status_matched and (
        endpoint.required_fields
        or endpoint.field_types
        or endpoint.expected_values
        or endpoint.json_schema is not None
    ):
        result.validate_json(
            required_fields=endpoint.required_fields or None,
            field_types=endpoint.field_types or None,
            expected_values=endpoint.expected_values or None,
            schema=endpoint.json_schema,
            update_result=True,
        )

    return result


def _build_result_from_error(
    endpoint: EndpointConfig,
    error_type: ErrorCategory,
    error_message: str,
    *,
    attempts: int,
    total_observed_ms: float,
    secrets: Sequence[str] = (),
) -> CheckResult:
    observed_ms = round(total_observed_ms, 3)
    return CheckResult(
        name=endpoint.name,
        url=redact_url(endpoint.url),
        method=endpoint.method,
        expected_status=endpoint.expected_status_codes,
        status_code=None,
        status=HealthStatus.UNHEALTHY,
        response_time=observed_ms,
        timing=TimingMetrics(
            request_duration_ms=observed_ms,
            server_reported_ms=None,
            total_observed_ms=observed_ms,
        ),
        error=redact_text(error_message, secrets),
        error_type=error_type,
        attempts=attempts,
        is_slow=False,
    )


class HealthChecker:
    """Executes health checks synchronously or asynchronously with retries and timing."""

    def __init__(
        self,
        *,
        sync_client: SyncHttpClient | None = None,
        async_client: AsyncHttpClient | None = None,
        monitoring: MonitoringConfig | None = None,
        performance: PerformanceConfig | None = None,
    ) -> None:
        self._sync_client = sync_client or SyncHttpClient()
        self._async_client = async_client or AsyncHttpClient()
        self._monitoring = monitoring or MonitoringConfig()
        self._performance = performance or PerformanceConfig()

    def _slow_threshold(self, endpoint: EndpointConfig) -> float:
        return (
            endpoint.slow_threshold_ms
            if endpoint.slow_threshold_ms is not None
            else self._performance.slow_threshold_ms
        )

    def check(self, endpoint: EndpointConfig) -> CheckResult:
        """Run a synchronous health check on a single endpoint."""
        max_retries = _effective_retries(endpoint, self._monitoring)
        overall_start = time.perf_counter()
        last_response: HttpResponseData | None = None
        last_error: tuple[ErrorCategory, str] | None = None
        secrets: list[str] = []
        attempts = 0

        for attempt_idx in range(max_retries + 1):
            attempts = attempt_idx + 1
            try:
                response, secrets = self._sync_client.send(
                    endpoint,
                    timeout_override=endpoint.timeout or self._monitoring.timeout,
                )
                last_response = response
                if attempt_idx < max_retries and _should_retry_response(
                    response.status_code, endpoint.expected_status_codes
                ):
                    delay = _compute_backoff(self._monitoring, attempt_idx)
                    if delay > 0:
                        time.sleep(delay)
                    continue

                total_ms = (time.perf_counter() - overall_start) * 1000.0
                return _build_result_from_response(
                    endpoint,
                    response,
                    attempts=attempts,
                    total_observed_ms=total_ms,
                    slow_threshold_ms=self._slow_threshold(endpoint),
                )
            except ConfigurationError:
                raise
            except Exception as exc:
                category, msg = classify_request_exception(exc, secrets)
                last_error = (category, msg)
                if attempt_idx < max_retries and _should_retry_category(category):
                    delay = _compute_backoff(self._monitoring, attempt_idx)
                    if delay > 0:
                        time.sleep(delay)
                    continue
                break

        total_ms = (time.perf_counter() - overall_start) * 1000.0
        if last_response is not None:
            return _build_result_from_response(
                endpoint,
                last_response,
                attempts=attempts,
                total_observed_ms=total_ms,
                slow_threshold_ms=self._slow_threshold(endpoint),
            )
        cat, msg = last_error or (ErrorCategory.UNKNOWN, "Unknown check failure.")
        return _build_result_from_error(
            endpoint,
            cat,
            msg,
            attempts=attempts,
            total_observed_ms=total_ms,
            secrets=secrets,
        )

    async def acheck(self, endpoint: EndpointConfig) -> CheckResult:
        """Run an asynchronous health check on a single endpoint."""
        max_retries = _effective_retries(endpoint, self._monitoring)
        overall_start = time.perf_counter()
        last_response: HttpResponseData | None = None
        last_error: tuple[ErrorCategory, str] | None = None
        secrets: list[str] = []
        attempts = 0

        for attempt_idx in range(max_retries + 1):
            attempts = attempt_idx + 1
            try:
                response, secrets = await self._async_client.send(
                    endpoint,
                    timeout_override=endpoint.timeout or self._monitoring.timeout,
                )
                last_response = response
                if attempt_idx < max_retries and _should_retry_response(
                    response.status_code, endpoint.expected_status_codes
                ):
                    delay = _compute_backoff(self._monitoring, attempt_idx)
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue

                total_ms = (time.perf_counter() - overall_start) * 1000.0
                return _build_result_from_response(
                    endpoint,
                    response,
                    attempts=attempts,
                    total_observed_ms=total_ms,
                    slow_threshold_ms=self._slow_threshold(endpoint),
                )
            except ConfigurationError:
                raise
            except Exception as exc:
                category, msg = classify_request_exception(exc, secrets)
                last_error = (category, msg)
                if attempt_idx < max_retries and _should_retry_category(category):
                    delay = _compute_backoff(self._monitoring, attempt_idx)
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue
                break

        total_ms = (time.perf_counter() - overall_start) * 1000.0
        if last_response is not None:
            return _build_result_from_response(
                endpoint,
                last_response,
                attempts=attempts,
                total_observed_ms=total_ms,
                slow_threshold_ms=self._slow_threshold(endpoint),
            )
        cat, msg = last_error or (ErrorCategory.UNKNOWN, "Unknown check failure.")
        return _build_result_from_error(
            endpoint,
            cat,
            msg,
            attempts=attempts,
            total_observed_ms=total_ms,
            secrets=secrets,
        )

    def check_many(
        self,
        endpoints: Sequence[EndpointConfig],
        *,
        concurrency: int | None = None,
    ) -> list[CheckResult]:
        """Run synchronous health checks across enabled endpoints, preserving input order."""
        active = [ep for ep in endpoints if ep.enabled]
        if not active:
            return []
        workers = min(concurrency or self._monitoring.concurrency, len(active))
        if workers <= 1 or len(active) == 1:
            return [self.check(ep) for ep in active]

        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(self.check, active))

    async def acheck_many(
        self,
        endpoints: Sequence[EndpointConfig],
        *,
        concurrency: int | None = None,
    ) -> list[CheckResult]:
        """Run asynchronous health checks across enabled endpoints with bounded concurrency."""
        active = [ep for ep in endpoints if ep.enabled]
        if not active:
            return []
        limit = max(1, concurrency or self._monitoring.concurrency)
        semaphore = asyncio.Semaphore(limit)

        async def _bounded_check(ep: EndpointConfig) -> CheckResult:
            async with semaphore:
                return await self.acheck(ep)

        return list(await asyncio.gather(*(_bounded_check(ep) for ep in active)))

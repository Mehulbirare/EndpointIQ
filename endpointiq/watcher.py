"""High-level public facade for EndpointIQ API monitoring and testing."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

from endpointiq.config import (
    AuthConfig,
    EndpointConfig,
    EndpointIQConfig,
    MonitoringConfig,
    PerformanceConfig,
    SecurityConfig,
)
from endpointiq.core.analyzer import (
    PerformanceAnalyzer,
    PerformanceSummary,
    SlowEndpointReport,
)
from endpointiq.core.client import AsyncHttpClient, SyncHttpClient
from endpointiq.core.health import HealthChecker
from endpointiq.core.monitor import (
    ContinuousMonitor,
    CycleCallback,
    EventCallback,
    MonitoringEvent,
    MonitorReport,
)
from endpointiq.models import CheckResult, HealthStatus, HttpMethod
from endpointiq.notifications import (
    BaseNotifier,
    EmailNotifier,
    NotificationManager,
    SlackNotifier,
)
from endpointiq.reports import generate_csv_report, generate_json_report
from endpointiq.storage.history import HistoryStore, UptimeStats
from endpointiq.workflows.engine import WorkflowEngine
from endpointiq.workflows.steps import WorkflowDefinition, WorkflowReport


class EndpointIQ:
    """Primary interface for configuring and checking API endpoints."""

    def __init__(
        self,
        config: EndpointIQConfig | None = None,
        *,
        timeout: float | None = None,
        interval: float | None = None,
        retries: int | None = None,
        concurrency: int | None = None,
        slow_threshold_ms: float | None = None,
        verify_ssl: bool | None = None,
        allow_private_networks: bool | None = None,
        allowed_hosts: Sequence[str] | None = None,
        security: SecurityConfig | None = None,
        storage_path: str | Path | None = None,
        enable_storage: bool | None = None,
        history_store: HistoryStore | None = None,
        notification_manager: NotificationManager | None = None,
        sync_transport: httpx.BaseTransport | None = None,
        async_transport: httpx.AsyncBaseTransport | None = None,
        dns_resolver: Callable[[str, int], list[str]] | None = None,
    ) -> None:
        base_config = config.model_copy(deep=True) if config is not None else EndpointIQConfig()

        if timeout is not None:
            base_config.monitoring.timeout = timeout
        if interval is not None:
            base_config.monitoring.interval = interval
        if retries is not None:
            base_config.monitoring.retries = retries
        if concurrency is not None:
            base_config.monitoring.concurrency = concurrency
        if slow_threshold_ms is not None:
            base_config.performance.slow_threshold_ms = slow_threshold_ms
        if security is not None:
            base_config.security = security.model_copy(deep=True)
        if verify_ssl is not None:
            base_config.security.verify_ssl = verify_ssl
        if allow_private_networks is not None:
            base_config.security.allow_private_networks = allow_private_networks
        if allowed_hosts is not None:
            base_config.security.allowed_hosts = list(allowed_hosts)
        if storage_path is not None:
            base_config.storage.path = str(storage_path)
            if enable_storage is None:
                base_config.storage.enabled = True
        if enable_storage is not None:
            base_config.storage.enabled = enable_storage

        self._config = base_config
        self._endpoints: list[EndpointConfig] = list(base_config.endpoints)
        self._owns_history_store = False
        self._history_store: HistoryStore | None = history_store
        if self._history_store is None and base_config.storage.enabled:
            self._history_store = HistoryStore(base_config.storage.path)
            self._owns_history_store = True
        self._sync_transport = sync_transport
        self._async_transport = async_transport
        self._dns_resolver = dns_resolver
        self._sync_client = SyncHttpClient(
            timeout=base_config.monitoring.timeout,
            max_connections=max(20, base_config.monitoring.concurrency * 2),
            security=base_config.security,
            transport=sync_transport,
            dns_resolver=dns_resolver,
        )
        self._async_client = AsyncHttpClient(
            timeout=base_config.monitoring.timeout,
            max_connections=max(20, base_config.monitoring.concurrency * 2),
            security=base_config.security,
            transport=async_transport,
            dns_resolver=dns_resolver,
        )
        self._checker = HealthChecker(
            sync_client=self._sync_client,
            async_client=self._async_client,
            monitoring=base_config.monitoring,
            performance=base_config.performance,
        )
        self._analyzer = PerformanceAnalyzer(
            slow_threshold_ms=base_config.performance.slow_threshold_ms
        )
        self._monitor = ContinuousMonitor(
            self._checker,
            interval_seconds=base_config.monitoring.interval,
            concurrency=base_config.monitoring.concurrency,
            repeated_error_threshold=(base_config.notifications.triggers.repeated_error_threshold),
            history_store=self._history_store,
        )
        self._notification_manager = notification_manager or self._build_notification_manager(
            base_config
        )
        self._workflow_engine = WorkflowEngine(
            security=base_config.security,
            sync_transport=sync_transport,
            async_transport=async_transport,
            dns_resolver=dns_resolver,
        )

    @classmethod
    def from_yaml(cls, path: str | Path, **overrides: Any) -> EndpointIQ:
        """Create an EndpointIQ instance from a YAML configuration file."""
        config = EndpointIQConfig.from_yaml(path)
        return cls(config=config, **overrides)

    @property
    def config(self) -> EndpointIQConfig:
        """Return the active EndpointIQ configuration."""
        return self._config

    @property
    def endpoints(self) -> list[EndpointConfig]:
        """Return registered endpoints."""
        return list(self._endpoints)

    @property
    def monitoring_config(self) -> MonitoringConfig:
        """Return monitoring defaults."""
        return self._config.monitoring

    @property
    def performance_config(self) -> PerformanceConfig:
        """Return performance threshold configuration."""
        return self._config.performance

    @property
    def security_config(self) -> SecurityConfig:
        """Return security policy configuration."""
        return self._config.security

    def add_endpoint(
        self,
        endpoint: EndpointConfig | None = None,
        *,
        name: str | None = None,
        url: str | None = None,
        method: HttpMethod | str = HttpMethod.GET,
        expected_status: int | list[int] = 200,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json: Any | None = None,
        data: dict[str, Any] | None = None,
        timeout: float | None = None,
        interval: float | None = None,
        retries: int | None = None,
        retry_non_idempotent: bool = False,
        slow_threshold_ms: float | None = None,
        auth: AuthConfig | None = None,
        enabled: bool = True,
        follow_redirects: bool = True,
        max_redirects: int = 5,
        verify_ssl: bool | None = None,
        allow_private_networks: bool | None = None,
        required_fields: list[str] | None = None,
        field_types: dict[str, str] | None = None,
        expected_values: dict[str, Any] | None = None,
        json_schema: dict[str, Any] | None = None,
    ) -> EndpointConfig:
        """Register an endpoint from an EndpointConfig or keyword arguments."""
        if endpoint is not None:
            self._endpoints.append(endpoint)
            return endpoint

        if not name or not url:
            raise ValueError("Both 'name' and 'url' are required when adding an endpoint.")

        ep = EndpointConfig(
            name=name,
            url=url,
            method=HttpMethod(method.upper()) if isinstance(method, str) else method,
            expected_status=expected_status,
            headers=headers or {},
            params=params or {},
            json=json,
            data=data,
            timeout=timeout,
            retries=retries,
            retry_non_idempotent=retry_non_idempotent,
            slow_threshold_ms=slow_threshold_ms,
            auth=auth,
            enabled=enabled,
            follow_redirects=follow_redirects,
            max_redirects=max_redirects,
            verify_ssl=verify_ssl,
            allow_private_networks=allow_private_networks,
            required_fields=required_fields or [],
            field_types=field_types or {},
            expected_values=expected_values or {},
            json_schema=json_schema,
        )
        self._endpoints.append(ep)
        return ep

    def remove_endpoint(self, name: str) -> bool:
        """Remove endpoints matching the given name. Return True if any were removed."""
        before = len(self._endpoints)
        self._endpoints = [ep for ep in self._endpoints if ep.name != name]
        return len(self._endpoints) < before

    @staticmethod
    def _build_notification_manager(config: EndpointIQConfig) -> NotificationManager:
        notifiers: list[BaseNotifier] = []
        if config.notifications.email and config.notifications.email.enabled:
            notifiers.append(EmailNotifier(config.notifications.email))
        if config.notifications.slack and config.notifications.slack.enabled:
            notifiers.append(SlackNotifier(config.notifications.slack))
        return NotificationManager(
            triggers=config.notifications.triggers,
            notifiers=notifiers,
        )

    @property
    def notification_manager(self) -> NotificationManager:
        """Return the configured NotificationManager."""
        return self._notification_manager

    def add_notifier(self, notifier: BaseNotifier) -> None:
        """Register an additional notification channel."""
        self._notification_manager.add_notifier(notifier)

    def _persist_if_enabled(self, results: Sequence[CheckResult]) -> None:
        if self._history_store is not None and results:
            self._history_store.save_results(results)

    def _require_history_store(self) -> HistoryStore:
        if self._history_store is None:
            self._history_store = HistoryStore(self._config.storage.path)
            self._owns_history_store = True
        return self._history_store

    def check_endpoint(self, name: str) -> CheckResult:
        """Synchronously check a single registered endpoint by name."""
        for ep in self._endpoints:
            if ep.name == name:
                result = self._checker.check(ep)
                self._persist_if_enabled([result])
                return result
        raise KeyError(f"No endpoint registered with name '{name}'.")

    async def acheck_endpoint(self, name: str) -> CheckResult:
        """Asynchronously check a single registered endpoint by name."""
        for ep in self._endpoints:
            if ep.name == name:
                result = await self._checker.acheck(ep)
                self._persist_if_enabled([result])
                return result
        raise KeyError(f"No endpoint registered with name '{name}'.")

    def check_all(self, *, concurrency: int | None = None) -> list[CheckResult]:
        """Synchronously check all enabled endpoints."""
        results = self._checker.check_many(self._endpoints, concurrency=concurrency)
        self._persist_if_enabled(results)
        return results

    async def acheck_all(self, *, concurrency: int | None = None) -> list[CheckResult]:
        """Asynchronously check all enabled endpoints."""
        results = await self._checker.acheck_many(self._endpoints, concurrency=concurrency)
        self._persist_if_enabled(results)
        return results

    def monitor(
        self,
        *,
        max_cycles: int | None = None,
        interval: float | None = None,
        concurrency: int | None = None,
        on_cycle: CycleCallback | None = None,
        on_event: EventCallback | None = None,
        install_signal_handlers: bool = False,
        notify: bool = True,
    ) -> MonitorReport:
        """Continuously monitor all enabled endpoints synchronously."""

        def _handle_event(ev: MonitoringEvent) -> None:
            if notify and self._notification_manager.notifiers:
                self._notification_manager.notify(ev)
            if on_event is not None:
                on_event(ev)

        return self._monitor.run(
            self._endpoints,
            max_cycles=max_cycles,
            interval_seconds=interval,
            concurrency=concurrency,
            on_cycle=on_cycle,
            on_event=_handle_event,
            install_signal_handlers=install_signal_handlers,
        )

    async def amonitor(
        self,
        *,
        max_cycles: int | None = None,
        interval: float | None = None,
        concurrency: int | None = None,
        on_cycle: CycleCallback | None = None,
        on_event: EventCallback | None = None,
        install_signal_handlers: bool = False,
        notify: bool = True,
    ) -> MonitorReport:
        """Continuously monitor all enabled endpoints asynchronously."""

        async def _handle_event(ev: MonitoringEvent) -> None:
            if notify and self._notification_manager.notifiers:
                await self._notification_manager.anotify(ev)
            if on_event is not None:
                import inspect

                cb_res = on_event(ev)
                if inspect.isawaitable(cb_res):
                    await cb_res

        return await self._monitor.arun(
            self._endpoints,
            max_cycles=max_cycles,
            interval_seconds=interval,
            concurrency=concurrency,
            on_cycle=on_cycle,
            on_event=_handle_event,
            install_signal_handlers=install_signal_handlers,
        )

    def export_report(
        self,
        results: Sequence[CheckResult],
        *,
        format: str = "json",
        output_path: str | Path | None = None,
    ) -> str:
        """Generate a JSON or CSV report for a sequence of CheckResult objects."""
        fmt = format.strip().lower()
        threshold = self._config.performance.slow_threshold_ms
        if fmt == "json":
            return generate_json_report(
                results,
                output_path=output_path,
                slow_threshold_ms=threshold,
            )
        if fmt == "csv":
            return generate_csv_report(
                results,
                output_path=output_path,
                slow_threshold_ms=threshold,
            )
        raise ValueError(f"Unsupported report format '{format}'. Expected 'json' or 'csv'.")

    def stop_monitoring(self) -> None:
        """Request graceful stop for an active continuous monitoring loop."""
        self._monitor.request_stop()

    def get_history(
        self,
        *,
        endpoint_name: str | None = None,
        limit: int | None = 100,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        status: HealthStatus | None = None,
    ) -> list[CheckResult]:
        """Retrieve persisted check history from SQLite."""
        return self._require_history_store().get_history(
            endpoint_name=endpoint_name,
            limit=limit,
            start_time=start_time,
            end_time=end_time,
            status=status,
        )

    def get_uptime(
        self,
        *,
        endpoint_name: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> UptimeStats:
        """Compute historical uptime percentage from SQLite records."""
        return self._require_history_store().calculate_uptime(
            endpoint_name=endpoint_name,
            start_time=start_time,
            end_time=end_time,
        )

    def get_historical_performance(
        self,
        *,
        endpoint_name: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> PerformanceSummary:
        """Compute historical performance statistics from SQLite records."""
        return self._require_history_store().get_performance_stats(
            endpoint_name=endpoint_name,
            start_time=start_time,
            end_time=end_time,
            slow_threshold_ms=self._config.performance.slow_threshold_ms,
        )

    def cleanup_history(self, retention_days: int | None = None) -> int:
        """Remove history records older than retention_days."""
        days = retention_days if retention_days is not None else self._config.storage.retention_days
        return self._require_history_store().cleanup_old_records(retention_days=days)

    def run_workflow(
        self,
        workflow: WorkflowDefinition | str | Path,
        *,
        variables: Mapping[str, Any] | None = None,
    ) -> WorkflowReport:
        """Execute a WorkflowDefinition or YAML workflow file synchronously."""
        definition = (
            WorkflowDefinition.from_yaml(workflow)
            if isinstance(workflow, (str, Path))
            else workflow
        )
        return self._workflow_engine.run(definition, variables=variables)

    async def arun_workflow(
        self,
        workflow: WorkflowDefinition | str | Path,
        *,
        variables: Mapping[str, Any] | None = None,
    ) -> WorkflowReport:
        """Execute a WorkflowDefinition or YAML workflow file asynchronously."""
        definition = (
            WorkflowDefinition.from_yaml(workflow)
            if isinstance(workflow, (str, Path))
            else workflow
        )
        return await self._workflow_engine.arun(definition, variables=variables)

    def analyze(
        self,
        results: Sequence[CheckResult],
        *,
        endpoint_name: str | None = None,
        slow_threshold_ms: float | None = None,
    ) -> PerformanceSummary:
        """Analyze performance metrics (min, avg, max, p50, p95, p99) for check results."""
        return self._analyzer.analyze(
            results,
            endpoint_name=endpoint_name,
            slow_threshold_ms=slow_threshold_ms,
        )

    def detect_slow_endpoints(
        self,
        results: Sequence[CheckResult],
        *,
        threshold_ms: float | None = None,
    ) -> list[SlowEndpointReport]:
        """Return endpoints exceeding configured slow response thresholds."""
        return self._analyzer.detect_slow_endpoints(results, threshold_ms=threshold_ms)

    def close(self) -> None:
        """Release synchronous HTTP client and owned storage resources."""
        self._sync_client.close()
        if self._owns_history_store and self._history_store is not None:
            self._history_store.close()

    async def aclose(self) -> None:
        """Release asynchronous and synchronous HTTP client and owned storage resources."""
        await self._async_client.aclose()
        self._sync_client.close()
        if self._owns_history_store and self._history_store is not None:
            self._history_store.close()

    def __enter__(self) -> EndpointIQ:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()

    async def __aenter__(self) -> EndpointIQ:
        return self

    async def __aexit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        await self.aclose()

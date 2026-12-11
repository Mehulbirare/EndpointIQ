# EndpointIQ Architecture

EndpointIQ is organized into modular subpackages separating transport, validation, analytics, persistence, workflows, notifications, reporting, and CLI presentation.

## Package Layout

- `endpointiq/watcher.py` — `EndpointIQ` high-level public facade uniting configuration, checking, monitoring, analytics, storage, workflows, and reporting.
- `endpointiq/config.py` — Pydantic v2 schemas (`EndpointIQConfig`, `EndpointConfig`, `AuthConfig`, `SecurityConfig`, `NotificationsConfig`) and YAML config loader.
- `endpointiq/models.py` — Core models (`CheckResult`, `TimingMetrics`, `ValidationResult`, `HealthStatus`, `ErrorCategory`, `HttpMethod`).
- `endpointiq/security.py` — URL validation, SSRF/private IP protection, DNS resolution checks, cross-origin detection, and secret/header/URL redaction.
- `endpointiq/core/` — `SyncHttpClient` and `AsyncHttpClient` (`client.py`), `HealthChecker` (`health.py`), `PerformanceAnalyzer` (`analyzer.py`), `ContinuousMonitor` (`monitor.py`), and `IntervalScheduler` (`scheduler.py`).
- `endpointiq/validators/` — JSON dot-path field/type/value validators (`json_validator.py`), `jsonschema` integration (`schema_validator.py`), and unified `ResponseValidator` (`response_validator.py`).
- `endpointiq/workflows/` — `VariableStore` & JSON/header extraction (`variables.py`), workflow step/report models (`steps.py`), and `WorkflowEngine` + `WorkflowBuilder` (`engine.py`).
- `endpointiq/storage/` — Versioned SQLite migrations (`migrations.py`), thread-safe DB wrapper (`database.py`), and `HistoryStore` (`history.py`).
- `endpointiq/notifications/` — `NotificationManager` with cooldown tracking (`base.py`), `EmailNotifier` (`email.py`), and `SlackNotifier` (`slack.py`).
- `endpointiq/reports/` — Structured JSON (`json_report.py`) and CSV (`csv_report.py`) report exporters.
- `endpointiq/cli/` — Typer application (`main.py`) and Rich-formatted CLI commands (`commands.py`).

## Design Principles

1. **Sync/Async Isolation**: `SyncHttpClient` (`httpx.Client`) and `AsyncHttpClient` (`httpx.AsyncClient`) never block each other's execution paths.
2. **Accurate Latency Attribution**: `TimingMetrics` records `request_duration_ms`, optional `server_reported_ms`, and `total_observed_ms` separately. Failed attempts without HTTP responses are excluded from HTTP latency percentiles so network outages do not distort latency distributions.
3. **Security by Default**: TLS verification and SSRF guards are enabled out of the box; credentials use `SecretStr` and environment-variable references and are never written to SQLite or reports by default.

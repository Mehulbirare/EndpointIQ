# Changelog

All notable changes to **EndpointIQ** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-11

### Added

- **Core Health Checker (`endpointiq.core`)**: Synchronous (`check_all`, `check_endpoint`) and asynchronous (`acheck_all`, `acheck_endpoint`) HTTP checks supporting `GET`, `POST`, `PUT`, `PATCH`, and `DELETE`, custom headers, query parameters, JSON/form bodies, idempotent-safe retries with exponential backoff, and detailed error taxonomy (DNS, SSL, connection, timeout, HTTP, validation, security).
- **Performance Analytics (`endpointiq.core.analyzer`)**: Millisecond timing metrics cleanly separating `request_duration_ms`, `server_reported_ms`, and `total_observed_ms`; `min`, `avg`, `max`, `p50`, `p95`, and `p99` percentiles; slow endpoint detection; and period comparison regression detection.
- **Response Validation (`endpointiq.validators`)**: `CheckResult.validate_json(...)` and `ResponseValidator` supporting HTTP status checks, required nested fields, strict type checking (`bool` vs `int` safe), expected values, JSON Schema validation, and custom Python validators.
- **Authentication (`endpointiq.config`)**: Bearer, Basic, API key (header/query), and Custom header authentication with `${ENV_VAR}` / `*_env` loading and `SecretStr` protection.
- **Continuous Monitoring (`endpointiq.core.monitor`, `endpointiq.core.scheduler`)**: Interval-compensated sync/async monitoring loops, state transition tracking (outage, repeated errors, slow response, recovery), and graceful shutdown.
- **SQLite History (`endpointiq.storage`)**: Versioned SQLite migrations, indexed check history, uptime calculation, historical performance analytics, retention cleanup, and zero persistence of credentials or response bodies by default.
- **Multi-Step Workflows (`endpointiq.workflows`)**: Sequential YAML and Python `WorkflowBuilder` workflows with variable interpolation (`{{var}}`), JSON/header/status extraction, per-step assertions, `stop_on_failure` / `continue_on_failure` control, and secret variable masking.
- **Notifications (`endpointiq.notifications`)**: Modular `NotificationManager` with cooldown deduplication, Email (SMTP/TLS/SSL), and Slack Incoming Webhook notifiers.
- **Reports & CLI (`endpointiq.reports`, `endpointiq.cli`)**: JSON and CSV report exporters and Typer + Rich CLI (`check`, `monitor`, `report`, `history`, `workflow run`, `config validate`, `version`).
- **Security Controls (`endpointiq.security`)**: SSL verification by default, SSRF private/loopback/link-local IP blocking, hop-by-hop redirect validation, cross-origin sensitive header stripping, and header/URL/log redaction.

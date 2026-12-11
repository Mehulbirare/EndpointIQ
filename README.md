# EndpointIQ

**Monitor Smarter. Test Better. Build Reliably.**

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

---

## 1. Product Introduction

**EndpointIQ** is a lightweight, developer-friendly Python toolkit and CLI for API health monitoring, automated API testing, response validation, performance analytics, multi-step workflow execution, and reliability tracking.

It provides two primary interfaces:

1. **Python Library (`endpointiq`)** for embedding API checks, assertions, monitoring, and workflows directly into applications and QA test suites.
2. **Command-Line Interface (`endpointiq`)** powered by Typer and Rich for running checks, continuous monitoring, historical queries, reports, and YAML workflows from a terminal.

---

## 2. Product Vision

EndpointIQ helps software engineers, QA automation engineers, and DevOps teams answer four critical questions about their APIs:

- Are endpoints reachable and returning expected HTTP status codes?
- Are JSON payloads structurally valid and returning expected data?
- How fast and consistent are responses (`min`, `avg`, `max`, `p50`, `p95`, `p99`)?
- When outages or regressions occur, are teams alerted promptly without noisy duplicate spam?

---

## 3. Features

- **API Health Checker**: `GET`, `POST`, `PUT`, `PATCH`, and `DELETE` requests with custom headers, query params, JSON/form payloads, timeouts, and DNS/SSL/connection/timeout error classification.
- **Synchronous & Asynchronous APIs**: Cleanly separated `check_all()` / `acheck_all()`, `monitor()` / `amonitor()`, and `run_workflow()` / `arun_workflow()` powered by HTTPX connection pooling.
- **Response Validation**: HTTP status validation, required nested fields (`user.email`, `items[0].id`), strict field type checking (`bool` vs `int` safe), expected value checks, JSON Schema (`jsonschema`), and custom Python validators.
- **Performance Analytics**: Millisecond response timing clearly distinguishing `request_duration_ms`, `server_reported_ms` (`Server-Timing` / `X-Response-Time`), and `total_observed_ms`, plus percentiles (`p50`, `p95`, `p99`), slow endpoint detection, and period-over-period regression comparisons.
- **Authentication**: Bearer token, HTTP Basic, API key (header or query parameter), and custom auth headers with environment-variable resolution and `SecretStr` protection.
- **Continuous Monitoring**: Interval-compensated scheduling, idempotent-safe retries (`POST`/`PATCH` are not retried automatically unless `retry_non_idempotent=True`), failure/recovery detection, and graceful shutdown.
- **Multi-Step Workflow Testing**: Sequential YAML and Python `WorkflowBuilder` workflows with response value extraction, template variable interpolation (`{{var}}`), step assertions, and secret variable masking.
- **SQLite History**: Versioned SQLite migrations, indexed check history, uptime calculation, performance stats, and retention cleanup without persisting response payloads or credentials.
- **Reports & Notifications**: JSON and CSV report export, Email (SMTP/TLS/SSL) and Slack Incoming Webhook alerts with cooldown deduplication.
- **Security Controls**: TLS verification enabled by default, SSRF private/loopback/link-local IP blocking, hop-by-hop redirect validation, cross-origin sensitive header stripping, and secret/URL/header redaction.

---

## 4. Installation

Requires **Python 3.10+**.

```bash
pip install endpointiq
```

For local development with testing, linting, and packaging tools:

```bash
pip install -e ".[dev]"
```

---

## 5. Quick Start

```python
from endpointiq import EndpointIQ

with EndpointIQ() as client:
    client.add_endpoint(
        name="Users API",
        url="https://example.com/api/users",
        method="GET",
        expected_status=200,
    )

    results = client.check_all()

    for result in results:
        print(result.name)
        print(result.status)
        print(result.response_time)
```

---

## 6. Basic API Monitoring

Use synchronous or asynchronous methods depending on your application:

```python
import asyncio
from endpointiq import EndpointIQ

# Synchronous
with EndpointIQ(timeout=10.0, concurrency=5) as iq:
    iq.add_endpoint(
        name="Create Order",
        url="https://api.example.com/orders",
        method="POST",
        expected_status=[200, 201],
        headers={"X-Tenant": "acme"},
        json={"item": "sku-42", "qty": 1},
    )
    results = iq.check_all()

# Asynchronous
async def run_async_checks() -> None:
    async with EndpointIQ() as iq:
        iq.add_endpoint(name="Users API", url="https://api.example.com/users")
        results = await iq.acheck_all()
        for res in results:
            print(res.name, res.status.value, res.response_time)

asyncio.run(run_async_checks())
```

---

## 7. Response Validation

Validate transient JSON responses directly on `CheckResult`, via declarative `EndpointConfig` rules, or standalone via `ResponseValidator`:

```python
validation = result.validate_json(
    required_fields=["id", "name", "email"],
    field_types={"id": int, "name": str},
    expected_values={"status": "active"},
    schema={
        "type": "object",
        "required": ["id", "name", "email"],
        "properties": {
            "id": {"type": "integer"},
            "email": {"type": "string"},
        },
    },
    custom_validators=[lambda body: len(body["name"]) > 0 or "Name cannot be empty"],
)

if not validation.is_valid:
    print("Validation errors:", validation.errors)
```

Invalid JSON bodies, empty responses, and missing nested fields are handled gracefully and reported in `validation.errors` and `result.validation_errors`.

---

## 8. Performance Analytics

EndpointIQ separates three timing dimensions on `result.timing`:

- `request_duration_ms`: Pure HTTP wire duration of the request exchange.
- `server_reported_ms`: Parsed from `Server-Timing` or `X-Response-Time` headers if present (`None` otherwise).
- `total_observed_ms`: Full observed check duration including redirects, retries, backoff, and validation.

```python
from endpointiq import PerformanceAnalyzer

analyzer = PerformanceAnalyzer(slow_threshold_ms=500.0)
summary = analyzer.analyze(results, endpoint_name="Users API")

print("Average (ms):", summary.avg_ms)
print("Min / Max (ms):", summary.min_ms, summary.max_ms)
print("p50 / p95 / p99:", summary.p50_ms, summary.p95_ms, summary.p99_ms)

slow_endpoints = analyzer.detect_slow_endpoints(results)
comparison = analyzer.compare_periods(baseline_results, current_results, regression_threshold_pct=20.0)
if comparison.is_regression:
    print("Regression detected:", comparison.regression_reasons)
```

---

## 9. Continuous Monitoring

```python
from endpointiq import EndpointIQ

with EndpointIQ(interval=60.0, storage_path="./endpointiq.db") as iq:
    iq.add_endpoint(name="Users API", url="https://api.example.com/users")
    report = iq.monitor(
        max_cycles=10,
        on_event=lambda ev: print(ev.event_type.value, ev.message),
        install_signal_handlers=True,
    )
    print("Uptime:", report.uptime_by_endpoint)
```

Asynchronous monitoring is available via `await iq.amonitor(...)`. Retries only run for idempotent methods (`GET`, `PUT`, `DELETE`) unless `retry_non_idempotent=True` is explicitly set.

---

## 10. Authentication

Load credentials safely from environment variables so secrets are never hardcoded or exposed:

```python
from endpointiq import AuthConfig, AuthType, EndpointIQ

with EndpointIQ() as iq:
    iq.add_endpoint(
        name="Bearer Protected",
        url="https://api.example.com/me",
        auth=AuthConfig(type=AuthType.BEARER, token_env="API_BEARER_TOKEN"),
    )
    iq.add_endpoint(
        name="Basic Protected",
        url="https://api.example.com/admin",
        auth=AuthConfig(
            type=AuthType.BASIC,
            username_env="API_USER",
            password_env="API_PASS",
        ),
    )
    iq.add_endpoint(
        name="API Key Protected",
        url="https://api.example.com/data",
        auth=AuthConfig(
            type=AuthType.API_KEY,
            api_key_env="SERVICE_API_KEY",
            header_name="X-API-Key",
        ),
    )
```

---

## 11. YAML Configuration

```yaml
project:
  name: EndpointIQ

monitoring:
  interval: 60
  timeout: 10
  retries: 2
  concurrency: 5

performance:
  slow_threshold_ms: 1000

storage:
  type: sqlite
  path: ./endpointiq.db
  enabled: true
  retention_days: 30

security:
  verify_ssl: true
  allow_private_networks: false

endpoints:
  - name: Users API
    url: https://example.com/api/users
    method: GET
    expected_status: 200
    enabled: true

  - name: Products API
    url: https://example.com/api/products
    method: GET
    expected_status: 200
    enabled: true
```

Load in Python with:

```python
from endpointiq import EndpointIQ

with EndpointIQ.from_yaml("config.yaml") as iq:
    results = iq.check_all()
```

---

## 12. Workflow Testing

Execute sequential multi-step flows where values extracted from one step feed subsequent requests:

```python
from endpointiq import EndpointIQ, HttpMethod, WorkflowBuilder

workflow = (
    WorkflowBuilder("User Order Flow")
    .add_step(
        "Login",
        "https://api.example.com/auth/login",
        method=HttpMethod.POST,
        json={"username": "alice", "password": "${LOGIN_PASSWORD}"},
        extract={"auth_token": "$.access_token", "user_id": "user.id"},
        required_fields=["access_token", "user.id"],
    )
    .add_step(
        "Get Profile",
        "https://api.example.com/users/{{user_id}}",
        headers={"Authorization": "Bearer {{auth_token}}"},
        required_fields=["id", "name", "email"],
    )
    .add_step(
        "Get Orders",
        "https://api.example.com/users/{{user_id}}/orders",
        headers={"Authorization": "Bearer {{auth_token}}"},
        required_fields=["orders"],
    )
    .build()
)

with EndpointIQ() as iq:
    report = iq.run_workflow(workflow)
    print(report.success, report.passed_steps, report.total_steps)
```

See [examples/workflow.yaml](examples/workflow.yaml) for YAML workflow syntax.

---

## 13. CLI Documentation

```bash
endpointiq --help
endpointiq version
endpointiq check https://example.com/api/users
endpointiq check --config config.yaml --report-format json --output report.json
endpointiq config validate config.yaml
endpointiq monitor config.yaml --interval 30 --cycles 5
endpointiq history --db ./endpointiq.db --endpoint "Users API" --limit 20
endpointiq report --db ./endpointiq.db --format csv --output report.csv
endpointiq workflow run workflow.yaml --var base_url=https://staging.example.com
```

For authorized local/internal endpoints during development, pass `--allow-private`.

---

## 14. Report Generation

Export JSON or CSV reports containing endpoint metadata, expected/actual status codes, health status, response times, timestamps, error details, uptime percentage, and latency percentiles:

```python
json_output = iq.export_report(results, format="json", output_path="reports/health.json")
csv_output = iq.export_report(results, format="csv", output_path="reports/health.csv")
```

---

## 15. Notifications

Configure Email (SMTP) and Slack Incoming Webhooks with alert cooldown deduplication:

```python
from endpointiq import (
    EmailNotificationConfig,
    EmailNotifier,
    EndpointIQ,
    SlackNotificationConfig,
    SlackNotifier,
)

with EndpointIQ(storage_path="./endpointiq.db") as iq:
    iq.add_notifier(
        SlackNotifier(
            SlackNotificationConfig(
                enabled=True,
                webhook_url_env="SLACK_WEBHOOK_URL",
                channel="#api-alerts",
            )
        )
    )
    iq.add_notifier(
        EmailNotifier(
            EmailNotificationConfig(
                enabled=True,
                smtp_host="smtp.example.com",
                smtp_port=587,
                username_env="SMTP_USER",
                password_env="SMTP_PASS",
                from_addr="alerts@example.com",
                to_addrs=["oncall@example.com"],
            )
        )
    )
```

Alerts trigger on unavailability, repeated errors (configurable threshold), slow responses, and recovery, with delivery errors handled gracefully so monitoring keeps running.

---

## 16. Database and History

```python
from endpointiq import HistoryStore

with HistoryStore("./endpointiq.db") as store:
    recent = store.get_endpoint_history("Users API", limit=50)
    uptime = store.calculate_uptime(endpoint_name="Users API")
    stats = store.get_performance_stats(endpoint_name="Users API")
    removed = store.cleanup_old_records(retention_days=30)
```

By default, SQLite history never persists request bodies, response bodies, or HTTP headers.

---

## 17. Error Handling

EndpointIQ defines explicit exception classes in `endpointiq.exceptions`:

- `EndpointIQError` (base exception)
- `ConfigurationError` (YAML or auth env errors)
- `ValidationError` (validation rule failures)
- `SecurityError` (SSRF, disallowed URL schemes, unsafe redirects)
- `RequestError` / `DNSResolutionError` (transport failures)
- `StorageError` (SQLite read/write errors)
- `WorkflowError` (undefined workflow variables or failed extractions)
- `NotificationError` (channel delivery errors)

During `check_all()` and `monitor()`, per-endpoint network/HTTP/security failures are captured cleanly on `CheckResult.error` and `CheckResult.error_type` (`dns_error`, `ssl_error`, `connection_error`, `timeout`, `http_error`, `validation_error`, `security_error`).

---

## 18. Security Guidelines

- **SSRF Protection**: Requests to private, loopback (`127.0.0.1`, `::1`), link-local (`169.254.169.254`), and internal hostnames (`localhost`, `*.internal`) are blocked by default. Explicitly opt in for authorized internal environments with `allow_private_networks=True`, `SecurityConfig(allowed_hosts=[...])`, or `--allow-private`.
- **Redirect Safety**: Redirect hops are validated individually against SSRF rules, and sensitive headers (`Authorization`, `Cookie`, `X-API-Key`) are stripped on cross-origin redirects.
- **TLS Verification**: Enabled by default (`verify_ssl=True`). Avoid disabling SSL verification in production.
- **Secret Protection**: Always prefer `*_env` fields or `${ENV_VAR}` over literal credentials. Sensitive headers, query params, and extracted workflow tokens are redacted automatically.

See [docs/security.md](docs/security.md) for details.

---

## 19. Development Setup

```bash
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
ruff check endpointiq tests
pytest --cov=endpointiq --cov-report=term-missing
```

---

## 20. Contribution Guidelines

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

---

## 21. License

EndpointIQ is released under the [MIT License](LICENSE).

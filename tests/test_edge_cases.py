"""Targeted edge-case tests covering error handling, security, storage, workflows, and CLI."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from endpointiq import (
    AuthConfig,
    AuthType,
    EmailNotificationConfig,
    EmailNotifier,
    EndpointConfig,
    EndpointIQ,
    HealthStatus,
    HistoryStore,
    HttpMethod,
    MonitoringEvent,
    MonitoringEventType,
    NotificationManager,
    NotificationTriggerConfig,
    ResponseValidator,
    SlackNotificationConfig,
    SlackNotifier,
    WorkflowBuilder,
    WorkflowDefinition,
)
from endpointiq.cli.main import app
from endpointiq.core.client import SyncHttpClient, classify_request_exception
from endpointiq.core.monitor import StateTracker
from endpointiq.exceptions import (
    ConfigurationError,
    SecurityError,
    StorageError,
    WorkflowError,
)
from endpointiq.models import CheckResult, ErrorCategory, TimingMetrics
from endpointiq.security import (
    is_cross_origin,
    is_private_or_reserved_ip,
    redact_url,
    resolve_env_value,
    validate_url,
)
from endpointiq.storage.database import SQLiteDatabase
from endpointiq.storage.history import MonitoringEventRecord
from endpointiq.workflows.variables import VariableStore

runner = CliRunner()


def test_security_and_env_edge_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EIQ_SAMPLE_VAR", "val123")
    assert resolve_env_value(None) is None
    assert resolve_env_value("${EIQ_SAMPLE_VAR}") == "val123"
    assert resolve_env_value("env:EIQ_SAMPLE_VAR") == "val123"
    with pytest.raises(ConfigurationError):
        resolve_env_value("env:UNSET_EIQ_VAR_ABC")
    with pytest.raises(ConfigurationError):
        resolve_env_value("${UNSET_EIQ_VAR_ABC}")

    assert redact_url("https://[bad") == "[INVALID_URL]"
    assert is_private_or_reserved_ip("not-an-ip") is False
    assert is_private_or_reserved_ip("fe80::1%eth0") is True

    assert is_cross_origin("http://a.com/x", "http://a.com:80/y") is False
    assert is_cross_origin("https://a.com/x", "https://a.com:8443/y") is True

    with pytest.raises(SecurityError):
        validate_url("", resolve_dns=False)
    with pytest.raises(SecurityError):
        validate_url("https:///no-host", resolve_dns=False)
    with pytest.raises(SecurityError):
        validate_url("https://example.com:99999/badport", resolve_dns=False)


def test_validator_edge_cases() -> None:
    # Non-mapping root payload
    bad_scalar = ResponseValidator.validate_json(
        '"hello"',
        required_fields=["id"],
        field_types={"id": "int"},
        expected_values={"id": 1},
    )
    assert bad_scalar.is_valid is False
    assert len(bad_scalar.errors) == 3

    # Top-level list with bracket index paths and missing type/value keys
    list_res = ResponseValidator.validate_json(
        [{"id": 1, "tags": ["a"]}],
        required_fields=["[0].id", "[0].tags[0]", "0.id"],
        field_types={"[0].id": "int", "[0].missing": "str"},
        expected_values={"[0].id": 1, "[0].missing": "x"},
    )
    assert list_res.is_valid is False
    assert any("[0].missing" in e for e in list_res.errors)

    # Empty string, invalid JSON bytes, invalid type specifier, invalid schema, raising validator
    assert ResponseValidator.validate_json("   ").is_valid is False
    assert ResponseValidator.validate_json(b"{bad").is_valid is False
    bad_spec = ResponseValidator.validate_json({"a": 1}, field_types={"a": "unknown_type"})
    assert bad_spec.is_valid is False
    bad_schema = ResponseValidator.validate_json({"a": 1}, schema={"type": 12345})
    assert bad_schema.is_valid is False

    def exploding(_: Any) -> bool:
        raise RuntimeError("boom")

    custom = ResponseValidator.validate_json(
        {"a": 1},
        custom_validators=[exploding, lambda _: ["err1", "err2"]],
    )
    assert len(custom.errors) == 3

    # CheckResult without response body
    empty_res = CheckResult(
        name="Empty",
        url="https://api.example.com",
        method=HttpMethod.GET,
        expected_status=[200],
        status=HealthStatus.UNHEALTHY,
        response_time=1.0,
        timing=TimingMetrics(request_duration_ms=1.0, total_observed_ms=1.0),
    )
    assert empty_res.validate_json(required_fields=["id"]).is_valid is False
    with pytest.raises(ValueError):
        empty_res.get_response_json()


def test_client_redirect_limits_body_conflicts_and_ssl_branch() -> None:
    def loop_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/missing-loc":
            return httpx.Response(302)
        return httpx.Response(302, headers={"Location": "https://api.example.com/loop"})

    client = SyncHttpClient(transport=httpx.MockTransport(loop_handler))
    try:
        with pytest.raises(Exception, match="maximum redirect"):
            client.send(
                EndpointConfig(name="Loop", url="https://api.example.com/loop", max_redirects=1)
            )
        no_loc_resp, _ = client.send(
            EndpointConfig(name="NoLoc", url="https://api.example.com/missing-loc")
        )
        assert no_loc_resp.status_code == 302
        assert no_loc_resp.redirect_count == 0
        with pytest.raises(ConfigurationError):
            client.send(
                EndpointConfig(
                    name="Conflict",
                    url="https://api.example.com/ok",
                    method=HttpMethod.POST,
                    json={"a": 1},
                    data={"b": "2"},
                )
            )
    finally:
        client.close()

    cat_unknown, _ = classify_request_exception(RuntimeError("unexpected"))
    assert cat_unknown == ErrorCategory.UNKNOWN

    # Basic auth missing fields raises ConfigurationError
    with pytest.raises(ConfigurationError):
        AuthConfig(type=AuthType.BASIC, username="only-user").resolve()
    with pytest.raises(ConfigurationError):
        AuthConfig(type=AuthType.API_KEY).resolve()
    with pytest.raises(ConfigurationError):
        AuthConfig(type=AuthType.CUSTOM).resolve()


@pytest.mark.asyncio
async def test_async_retries_and_endpoint_lookup() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(502)
        return httpx.Response(200, json={"ok": True})

    async with EndpointIQ(retries=1, async_transport=httpx.MockTransport(handler)) as iq:
        iq.config.monitoring.retry_delay = 0.0
        iq.add_endpoint(name="AsyncRetry", url="https://api.example.com/retry")
        res = await iq.acheck_endpoint("AsyncRetry")
        assert res.is_healthy is True
        assert res.attempts == 2
        with pytest.raises(KeyError):
            await iq.acheck_endpoint("Missing")
        assert iq.remove_endpoint("AsyncRetry") is True
        assert iq.check_all() == []


def test_storage_and_monitor_edge_cases(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "edge.db"
    now = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)

    with HistoryStore(db_path) as store:
        store.save_result(
            CheckResult(
                name="API",
                url="https://api.example.com",
                method=HttpMethod.GET,
                expected_status=[200],
                status_code=200,
                status=HealthStatus.HEALTHY,
                response_time=12.0,
                timing=TimingMetrics(request_duration_ms=12.0, total_observed_ms=12.0),
                timestamp=now,
            )
        )
        store.save_event(
            MonitoringEventRecord(
                endpoint_name="API",
                event_type="failure_detected",
                previous_status="healthy",
                new_status="unhealthy",
                message="down",
                created_at=now,
            )
        )
        filtered = store.get_history(
            endpoint_name="API",
            start_time=now - timedelta(minutes=1),
            end_time=now + timedelta(minutes=1),
            status=HealthStatus.HEALTHY,
        )
        assert len(filtered) == 1
        events = store.get_events(endpoint_name="API")
        assert len(events) == 1
        with pytest.raises(ValueError):
            store.cleanup_old_records(-1)

    # Closed DB raises StorageError
    db = SQLiteDatabase(":memory:")
    db.close()
    with pytest.raises(StorageError):
        db.execute("SELECT 1")
    with pytest.raises(StorageError):
        db.fetchall("SELECT 1")
    with pytest.raises(StorageError):
        db.fetchone("SELECT 1")

    # Corrupted connection triggers rollback/StorageError on migration failure
    raw_conn = sqlite3.connect(":memory:")
    raw_conn.close()
    from endpointiq.storage.migrations import apply_migrations

    with pytest.raises(StorageError):
        apply_migrations(raw_conn)

    # StateTracker validation
    with pytest.raises(ValueError):
        StateTracker(repeated_error_threshold=0)


def test_workflow_and_notification_edge_cases(tmp_path: Path) -> None:
    store = VariableStore({"k": "v"})
    with pytest.raises(WorkflowError):
        store.get("missing")
    with pytest.raises(WorkflowError):
        store.render_string("${MISSING_ENV_XYZ_123}")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/bad-json":
            return httpx.Response(200, text="not-json", headers={"X-Code": "abc"})
        return httpx.Response(200, json={"ok": True})

    wf = (
        WorkflowBuilder("Edge Workflow")
        .add_step(
            "Missing Extract",
            "https://api.example.com/bad-json",
            extract={"tok": "$.missing", "status": "status_code", "hdr": "header.X-Code"},
        )
        .build()
    )
    with EndpointIQ(sync_transport=httpx.MockTransport(handler)) as iq:
        rep = iq.run_workflow(wf)
        assert rep.success is False
        assert rep.failed_steps == 1

    bad_wf_file = tmp_path / "bad_wf.yaml"
    bad_wf_file.write_text("- not a mapping", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        WorkflowDefinition.from_yaml(bad_wf_file)
    with pytest.raises(ConfigurationError):
        WorkflowDefinition.from_yaml(tmp_path / "missing.yaml")

    # Notification edge cases: disabled triggers & failing channels
    triggers = NotificationTriggerConfig(
        on_unavailable=False,
        on_repeated_errors=False,
        on_slow_response=True,
        slow_threshold_ms=100.0,
        on_recovery=False,
    )
    mgr = NotificationManager(triggers=triggers)
    res = CheckResult(
        name="SlowAPI",
        url="https://api.example.com",
        method=HttpMethod.GET,
        expected_status=[200],
        status_code=200,
        status=HealthStatus.DEGRADED,
        response_time=50.0,
        timing=TimingMetrics(request_duration_ms=50.0, total_observed_ms=50.0),
        is_slow=True,
    )
    assert (
        mgr.should_notify(
            MonitoringEvent(
                endpoint_name="SlowAPI",
                event_type=MonitoringEventType.FAILURE_DETECTED,
                new_status=HealthStatus.UNHEALTHY,
                consecutive_failures=1,
                result=res,
                message="fail",
            )
        )
        is False
    )
    assert (
        mgr.should_notify(
            MonitoringEvent(
                endpoint_name="SlowAPI",
                event_type=MonitoringEventType.SLOW_RESPONSE,
                new_status=HealthStatus.DEGRADED,
                consecutive_failures=0,
                result=res,
                message="slow",
            )
        )
        is False
    )
    assert (
        mgr.should_notify(
            MonitoringEvent(
                endpoint_name="SlowAPI",
                event_type=MonitoringEventType.RECOVERY_DETECTED,
                new_status=HealthStatus.HEALTHY,
                consecutive_failures=0,
                result=res,
                message="recovered",
            )
        )
        is False
    )

    # Slack HTTP 500 & insecure scheme check
    slack_http = SlackNotifier(
        SlackNotificationConfig(enabled=True, webhook_url="http://hooks.example.com/x")
    )
    assert (
        NotificationManager(notifiers=[slack_http])
        .notify(
            MonitoringEvent(
                endpoint_name="A",
                event_type=MonitoringEventType.FAILURE_DETECTED,
                new_status=HealthStatus.UNHEALTHY,
                consecutive_failures=1,
                result=res,
                message="down",
            )
        )[0]
        .delivered
        is False
    )

    # Email SSL error handled gracefully
    def broken_smtp(*args: object, **kwargs: object) -> Any:
        raise OSError("SMTP unreachable")

    email_n = EmailNotifier(
        EmailNotificationConfig(
            enabled=True,
            smtp_host="smtp.example.com",
            from_addr="a@b.com",
            to_addrs=["c@d.com"],
        ),
        smtp_factory=broken_smtp,
    )
    out = NotificationManager(notifiers=[email_n]).notify(
        MonitoringEvent(
            endpoint_name="A",
            event_type=MonitoringEventType.FAILURE_DETECTED,
            new_status=HealthStatus.UNHEALTHY,
            consecutive_failures=1,
            result=res,
            message="down",
        )
    )
    assert out[0].delivered is False


def test_cli_error_and_flag_paths(tmp_path: Path) -> None:
    bad_hdr = runner.invoke(app, ["check", "https://a.com", "--header", "InvalidNoColon"])
    assert bad_hdr.exit_code == 2
    assert runner.invoke(app, ["check", "https://a.com", "--config", "x.yaml"]).exit_code == 2
    assert runner.invoke(app, ["report", "--db", str(tmp_path / "none.db")]).exit_code == 2
    assert runner.invoke(app, ["history", "--db", str(tmp_path / "none.db")]).exit_code == 2

    db_file = tmp_path / "empty.db"
    with HistoryStore(db_file):
        pass
    assert runner.invoke(app, ["report", "--db", str(db_file), "--format", "bad"]).exit_code == 2
    hist_empty = runner.invoke(app, ["history", "--db", str(db_file)])
    assert hist_empty.exit_code == 0
    assert "No historical records" in hist_empty.stdout

    empty_cfg = tmp_path / "empty.yaml"
    empty_cfg.write_text("project:\n  name: Empty\n", encoding="utf-8")
    assert runner.invoke(app, ["check", "--config", str(empty_cfg)]).exit_code == 2
    assert runner.invoke(app, ["monitor", str(empty_cfg), "--once"]).exit_code == 2
    assert runner.invoke(app, ["monitor", str(empty_cfg), "--cycles", "0"]).exit_code == 2

    bad_wf = tmp_path / "missing_wf.yaml"
    assert runner.invoke(app, ["workflow", "run", str(bad_wf)]).exit_code == 2

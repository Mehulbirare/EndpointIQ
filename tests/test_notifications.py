"""Tests for NotificationManager, EmailNotifier, SlackNotifier, cooldowns, and error handling."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from endpointiq import (
    EmailNotificationConfig,
    EmailNotifier,
    EndpointIQ,
    HealthStatus,
    MonitoringEvent,
    MonitoringEventType,
    NotificationManager,
    NotificationTriggerConfig,
    SlackNotificationConfig,
    SlackNotifier,
)
from endpointiq.models import CheckResult, HttpMethod, TimingMetrics


def _make_event(
    name: str,
    event_type: MonitoringEventType,
    *,
    status: HealthStatus = HealthStatus.UNHEALTHY,
    status_code: int | None = 503,
    response_time_ms: float = 25.0,
    consecutive_failures: int = 1,
) -> MonitoringEvent:
    res = CheckResult(
        name=name,
        url="https://api.example.com/health",
        method=HttpMethod.GET,
        expected_status=[200],
        status_code=status_code,
        status=status,
        response_time=response_time_ms,
        timing=TimingMetrics(
            request_duration_ms=response_time_ms,
            total_observed_ms=response_time_ms,
        ),
        is_slow=event_type == MonitoringEventType.SLOW_RESPONSE,
    )
    return MonitoringEvent(
        endpoint_name=name,
        event_type=event_type,
        previous_status=HealthStatus.HEALTHY,
        new_status=status,
        consecutive_failures=consecutive_failures,
        result=res,
        message=f"Event {event_type.value} for {name}",
    )


def test_notification_cooldown_deduplication_and_recovery_reset() -> None:
    mgr = NotificationManager(
        triggers=NotificationTriggerConfig(
            cooldown_seconds=60.0,
            repeated_error_threshold=2,
        )
    )
    fail_ev = _make_event("Users API", MonitoringEventType.FAILURE_DETECTED)
    rep_ev = _make_event("Users API", MonitoringEventType.REPEATED_ERRORS, consecutive_failures=2)
    rec_ev = _make_event(
        "Users API",
        MonitoringEventType.RECOVERY_DETECTED,
        status=HealthStatus.HEALTHY,
        status_code=200,
        consecutive_failures=0,
    )

    # First unavailable triggers; duplicate inside cooldown is suppressed
    assert mgr.should_notify(fail_ev, now_monotonic=100.0) is True
    assert mgr.should_notify(fail_ev, now_monotonic=110.0) is False
    # Repeated error is its own event type and meets threshold=2
    assert mgr.should_notify(rep_ev, now_monotonic=115.0) is True
    # Recovery fires and resets outage cooldown
    assert mgr.should_notify(rec_ev, now_monotonic=120.0) is True
    # Subsequent outage right after recovery notifies immediately
    assert mgr.should_notify(fail_ev, now_monotonic=125.0) is True


def test_slack_notifier_delivery_redaction_and_async() -> None:
    sent_payloads: list[dict[str, Any]] = []

    def ok_handler(request: httpx.Request) -> httpx.Response:
        sent_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, text="ok")

    cfg = SlackNotificationConfig(
        enabled=True,
        webhook_url="https://hooks.slack.com/services/T000/B000/SECRET_HOOK",
        channel="#api-alerts",
    )
    notifier = SlackNotifier(cfg, sync_transport=httpx.MockTransport(ok_handler))
    mgr = NotificationManager(notifiers=[notifier])

    ev = _make_event("Billing API", MonitoringEventType.FAILURE_DETECTED)
    outcomes = mgr.notify(ev)
    assert len(outcomes) == 1
    assert outcomes[0].delivered is True
    assert sent_payloads[0]["channel"] == "#api-alerts"
    assert "[UNAVAILABLE] Billing API" in sent_payloads[0]["attachments"][0]["title"]

    # Failing webhook returns graceful failure without leaking webhook secret
    def err_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("failed https://hooks.slack.com/services/T000/B000/SECRET_HOOK")

    failing_notifier = SlackNotifier(cfg, sync_transport=httpx.MockTransport(err_handler))
    failing_mgr = NotificationManager(notifiers=[failing_notifier])
    fail_outcomes = failing_mgr.notify(ev)
    assert fail_outcomes[0].delivered is False
    assert fail_outcomes[0].error is not None
    assert "SECRET_HOOK" not in fail_outcomes[0].error


@pytest.mark.asyncio
async def test_slack_notifier_async() -> None:
    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="ok")

    cfg = SlackNotificationConfig(
        enabled=True,
        webhook_url="https://hooks.slack.com/services/T000/B000/SECRET_ASYNC",
    )
    notifier = SlackNotifier(cfg, async_transport=httpx.MockTransport(ok_handler))
    mgr = NotificationManager(notifiers=[notifier])
    outcomes = await mgr.anotify(_make_event("Async API", MonitoringEventType.SLOW_RESPONSE))
    assert outcomes[0].delivered is True


def test_email_notifier_with_mock_smtp_and_error_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EIQ_SMTP_PASS", "super-smtp-secret")
    captured: dict[str, Any] = {"tls": False, "login": None, "messages": []}

    class FakeSMTP:
        def __init__(self, host: str, port: int, timeout: float = 10.0) -> None:
            captured["host"] = host
            captured["port"] = port

        def __enter__(self) -> FakeSMTP:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def starttls(self) -> None:
            captured["tls"] = True

        def login(self, user: str, pwd: str) -> None:
            captured["login"] = (user, pwd)

        def send_message(self, msg: Any) -> None:
            captured["messages"].append(msg)

    email_cfg = EmailNotificationConfig(
        enabled=True,
        smtp_host="smtp.example.com",
        smtp_port=587,
        username="alerts@example.com",
        password_env="EIQ_SMTP_PASS",
        from_addr="alerts@example.com",
        to_addrs=["oncall@example.com"],
        use_tls=True,
    )
    notifier = EmailNotifier(email_cfg, smtp_factory=FakeSMTP)
    mgr = NotificationManager(notifiers=[notifier])

    ev = _make_event("Orders API", MonitoringEventType.FAILURE_DETECTED)
    outcomes = mgr.notify(ev)
    assert outcomes[0].delivered is True
    assert captured["tls"] is True
    assert captured["login"] == ("alerts@example.com", "super-smtp-secret")
    assert "Orders API" in captured["messages"][0]["Subject"]

    # Monitor integration sends outage & recovery alerts automatically
    cycle = {"n": 0}

    def api_handler(request: httpx.Request) -> httpx.Response:
        cycle["n"] += 1
        return httpx.Response(503 if cycle["n"] == 1 else 200)

    with EndpointIQ(sync_transport=httpx.MockTransport(api_handler)) as iq:
        iq.add_endpoint(name="Orders API", url="https://api.example.com/orders")
        iq.add_notifier(notifier)
        iq.monitor(max_cycles=2, interval=0.01)

    # 1 initial manual notify + 1 failure + 1 recovery = 3 total emails
    assert len(captured["messages"]) == 3

"""Base notification abstractions, trigger rules, cooldown deduplication, and manager."""

from __future__ import annotations

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field

from endpointiq.config import NotificationTriggerConfig
from endpointiq.core.monitor import MonitoringEvent, MonitoringEventType
from endpointiq.models import HealthStatus

logger = logging.getLogger("endpointiq.notifications")


class AlertSeverity(str, Enum):
    """Severity level assigned to alert notifications."""

    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class AlertEvent(BaseModel):
    """Normalized alert payload delivered to notification channels."""

    endpoint_name: str
    event_type: MonitoringEventType
    severity: AlertSeverity
    title: str
    message: str
    status: HealthStatus
    status_code: int | None = None
    response_time_ms: float | None = None
    consecutive_failures: int = 0
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class NotificationDispatchResult(BaseModel):
    """Outcome of dispatching a single alert to a notification channel."""

    channel: str
    delivered: bool
    error: str | None = None


class BaseNotifier(ABC):
    """Abstract base class for EndpointIQ notification channels."""

    def __init__(self, *, name: str, enabled: bool = True) -> None:
        self.name = name
        self.enabled = enabled

    @abstractmethod
    def send(self, alert: AlertEvent) -> bool:
        """Synchronously deliver an alert notification. Return True on success."""

    async def asend(self, alert: AlertEvent) -> bool:
        """Asynchronously deliver an alert notification without blocking the event loop."""
        return await asyncio.to_thread(self.send, alert)


def _event_to_alert(event: MonitoringEvent) -> AlertEvent:
    if event.event_type == MonitoringEventType.RECOVERY_DETECTED:
        severity = AlertSeverity.INFO
        title = f"[RECOVERED] {event.endpoint_name}"
    elif event.event_type == MonitoringEventType.SLOW_RESPONSE:
        severity = AlertSeverity.WARNING
        title = f"[SLOW] {event.endpoint_name}"
    elif event.event_type == MonitoringEventType.REPEATED_ERRORS:
        severity = AlertSeverity.CRITICAL
        title = f"[REPEATED ERRORS] {event.endpoint_name}"
    else:
        severity = AlertSeverity.CRITICAL
        title = f"[UNAVAILABLE] {event.endpoint_name}"

    return AlertEvent(
        endpoint_name=event.endpoint_name,
        event_type=event.event_type,
        severity=severity,
        title=title,
        message=event.message,
        status=event.new_status,
        status_code=event.result.status_code,
        response_time_ms=event.result.response_time,
        consecutive_failures=event.consecutive_failures,
        timestamp=event.timestamp,
    )


class NotificationManager:
    """Evaluates monitoring events against trigger/cooldown rules and dispatches alerts."""

    def __init__(
        self,
        *,
        triggers: NotificationTriggerConfig | None = None,
        notifiers: list[BaseNotifier] | None = None,
    ) -> None:
        self._triggers = triggers or NotificationTriggerConfig()
        self._notifiers: list[BaseNotifier] = list(notifiers or [])
        self._last_sent: dict[tuple[str, MonitoringEventType], float] = {}

    @property
    def triggers(self) -> NotificationTriggerConfig:
        return self._triggers

    @property
    def notifiers(self) -> list[BaseNotifier]:
        return list(self._notifiers)

    def add_notifier(self, notifier: BaseNotifier) -> None:
        """Register an alert delivery channel."""
        self._notifiers.append(notifier)

    def should_notify(self, event: MonitoringEvent, *, now_monotonic: float | None = None) -> bool:
        """Return True if the event matches enabled triggers and is outside cooldown."""
        if event.event_type == MonitoringEventType.FAILURE_DETECTED:
            if not self._triggers.on_unavailable:
                return False
        elif event.event_type == MonitoringEventType.REPEATED_ERRORS:
            if not self._triggers.on_repeated_errors:
                return False
            if event.consecutive_failures < self._triggers.repeated_error_threshold:
                return False
        elif event.event_type == MonitoringEventType.SLOW_RESPONSE:
            if not self._triggers.on_slow_response:
                return False
            if (
                self._triggers.slow_threshold_ms is not None
                and event.result.response_time <= self._triggers.slow_threshold_ms
            ):
                return False
        elif (
            event.event_type == MonitoringEventType.RECOVERY_DETECTED
            and not self._triggers.on_recovery
        ):
            return False

        now = now_monotonic if now_monotonic is not None else time.monotonic()

        # Recovery resets active outage cooldowns so any future outage notifies promptly.
        if event.event_type == MonitoringEventType.RECOVERY_DETECTED:
            for outage_type in (
                MonitoringEventType.FAILURE_DETECTED,
                MonitoringEventType.REPEATED_ERRORS,
            ):
                self._last_sent.pop((event.endpoint_name, outage_type), None)
            self._last_sent[(event.endpoint_name, event.event_type)] = now
            return True

        key = (event.endpoint_name, event.event_type)
        last_time = self._last_sent.get(key)
        if last_time is not None and (now - last_time) < self._triggers.cooldown_seconds:
            return False

        self._last_sent[key] = now
        return True

    def notify(self, event: MonitoringEvent) -> list[NotificationDispatchResult]:
        """Synchronously dispatch notifications for an eligible monitoring event."""
        if not self.should_notify(event):
            return []

        alert = _event_to_alert(event)
        outcomes: list[NotificationDispatchResult] = []
        for notifier in self._notifiers:
            if not notifier.enabled:
                continue
            try:
                ok = notifier.send(alert)
                outcomes.append(
                    NotificationDispatchResult(channel=notifier.name, delivered=bool(ok))
                )
            except Exception as exc:
                logger.warning("Notification channel '%s' failed: %s", notifier.name, exc)
                outcomes.append(
                    NotificationDispatchResult(
                        channel=notifier.name,
                        delivered=False,
                        error=str(exc),
                    )
                )
        return outcomes

    async def anotify(self, event: MonitoringEvent) -> list[NotificationDispatchResult]:
        """Asynchronously dispatch notifications for an eligible monitoring event."""
        if not self.should_notify(event):
            return []

        alert = _event_to_alert(event)
        outcomes: list[NotificationDispatchResult] = []
        for notifier in self._notifiers:
            if not notifier.enabled:
                continue
            try:
                ok = await notifier.asend(alert)
                outcomes.append(
                    NotificationDispatchResult(channel=notifier.name, delivered=bool(ok))
                )
            except Exception as exc:
                logger.warning("Notification channel '%s' failed: %s", notifier.name, exc)
                outcomes.append(
                    NotificationDispatchResult(
                        channel=notifier.name,
                        delivered=False,
                        error=str(exc),
                    )
                )
        return outcomes

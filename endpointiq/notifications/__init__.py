"""Notification channels and alert dispatching manager for EndpointIQ."""

from endpointiq.notifications.base import (
    AlertEvent,
    AlertSeverity,
    BaseNotifier,
    NotificationDispatchResult,
    NotificationManager,
    NotificationTriggerConfig,
)
from endpointiq.notifications.email import EmailNotificationConfig, EmailNotifier
from endpointiq.notifications.slack import SlackNotificationConfig, SlackNotifier

__all__ = [
    "AlertEvent",
    "AlertSeverity",
    "BaseNotifier",
    "EmailNotificationConfig",
    "EmailNotifier",
    "NotificationDispatchResult",
    "NotificationManager",
    "NotificationTriggerConfig",
    "SlackNotificationConfig",
    "SlackNotifier",
]

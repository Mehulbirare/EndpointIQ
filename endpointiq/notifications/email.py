"""SMTP email notification channel for EndpointIQ."""

from __future__ import annotations

import smtplib
from collections.abc import Callable
from email.message import EmailMessage
from typing import Any

from endpointiq.config import EmailNotificationConfig
from endpointiq.exceptions import NotificationError
from endpointiq.notifications.base import AlertEvent, BaseNotifier
from endpointiq.security import redact_text


class EmailNotifier(BaseNotifier):
    """Sends alert notifications over SMTP with TLS/SSL support."""

    def __init__(
        self,
        config: EmailNotificationConfig,
        *,
        smtp_factory: Callable[..., Any] | None = None,
    ) -> None:
        super().__init__(name="email", enabled=config.enabled)
        self._config = config
        self._smtp_factory = smtp_factory

    def _build_message(self, alert: AlertEvent) -> EmailMessage:
        msg = EmailMessage()
        msg["Subject"] = f"EndpointIQ Alert: {alert.title}"
        msg["From"] = self._config.from_addr
        msg["To"] = ", ".join(self._config.to_addrs)
        body_lines = [
            f"Endpoint: {alert.endpoint_name}",
            f"Event: {alert.event_type.value}",
            f"Severity: {alert.severity.value.upper()}",
            f"Health Status: {alert.status.value}",
            f"HTTP Status: {alert.status_code if alert.status_code is not None else 'N/A'}",
            (
                f"Response Time: {alert.response_time_ms:.2f} ms"
                if alert.response_time_ms is not None
                else "Response Time: N/A"
            ),
            f"Consecutive Failures: {alert.consecutive_failures}",
            f"Timestamp (UTC): {alert.timestamp.isoformat()}",
            "",
            f"Details: {alert.message}",
        ]
        msg.set_content("\n".join(body_lines))
        return msg

    def send(self, alert: AlertEvent) -> bool:
        """Connect to SMTP server and deliver the formatted alert message."""
        if not self.enabled:
            return False

        user, pwd = self._config.resolve_auth()
        msg = self._build_message(alert)
        secrets = [pwd] if pwd else []

        try:
            if self._smtp_factory is not None:
                client = self._smtp_factory(
                    self._config.smtp_host,
                    self._config.smtp_port,
                    timeout=self._config.timeout,
                )
            elif self._config.use_ssl:
                client = smtplib.SMTP_SSL(
                    self._config.smtp_host,
                    self._config.smtp_port,
                    timeout=self._config.timeout,
                )
            else:
                client = smtplib.SMTP(
                    self._config.smtp_host,
                    self._config.smtp_port,
                    timeout=self._config.timeout,
                )

            with client as server:
                if self._config.use_tls and not self._config.use_ssl:
                    server.starttls()
                if user and pwd:
                    server.login(user, pwd)
                server.send_message(msg)
            return True
        except Exception as exc:
            raise NotificationError(
                f"Failed to send email alert: {redact_text(str(exc), secrets)}"
            ) from exc

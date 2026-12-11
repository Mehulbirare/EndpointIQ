"""Slack webhook notification channel for EndpointIQ."""

from __future__ import annotations

from typing import Any

import httpx

from endpointiq.config import SlackNotificationConfig
from endpointiq.exceptions import NotificationError, SecurityError
from endpointiq.notifications.base import AlertEvent, AlertSeverity, BaseNotifier
from endpointiq.security import redact_text, validate_url


def _severity_color(severity: AlertSeverity) -> str:
    if severity == AlertSeverity.INFO:
        return "#2eb886"
    if severity == AlertSeverity.WARNING:
        return "#daa038"
    return "#a30200"


class SlackNotifier(BaseNotifier):
    """Sends structured alert payloads to a Slack Incoming Webhook."""

    def __init__(
        self,
        config: SlackNotificationConfig,
        *,
        sync_transport: httpx.BaseTransport | None = None,
        async_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(name="slack", enabled=config.enabled)
        self._config = config
        self._sync_transport = sync_transport
        self._async_transport = async_transport

    def _build_payload(self, alert: AlertEvent) -> dict[str, Any]:
        fields = [
            {"title": "Endpoint", "value": alert.endpoint_name, "short": True},
            {"title": "Status", "value": alert.status.value.upper(), "short": True},
            {
                "title": "HTTP Code",
                "value": str(alert.status_code) if alert.status_code is not None else "N/A",
                "short": True,
            },
            {
                "title": "Response Time",
                "value": (
                    f"{alert.response_time_ms:.2f} ms"
                    if alert.response_time_ms is not None
                    else "N/A"
                ),
                "short": True,
            },
        ]
        payload: dict[str, Any] = {
            "username": self._config.username,
            "attachments": [
                {
                    "color": _severity_color(alert.severity),
                    "title": alert.title,
                    "text": alert.message,
                    "fields": fields,
                    "ts": int(alert.timestamp.timestamp()),
                }
            ],
        }
        if self._config.channel:
            payload["channel"] = self._config.channel
        return payload

    def _validated_webhook(self, *, resolve_dns: bool) -> str:
        url = self._config.resolve_webhook_url()
        try:
            validate_url(
                url,
                allow_private_networks=self._config.allow_private_networks,
                resolve_dns=resolve_dns,
            )
        except SecurityError as exc:
            raise NotificationError(
                f"Slack webhook URL rejected by security policy: {redact_text(str(exc), [url])}"
            ) from exc
        if not url.lower().startswith("https://") and not self._config.allow_private_networks:
            raise NotificationError("Slack webhook URL must use HTTPS.")
        return url

    def send(self, alert: AlertEvent) -> bool:
        """Synchronously post alert payload to Slack webhook."""
        if not self.enabled:
            return False

        webhook = self._validated_webhook(resolve_dns=self._sync_transport is None)
        payload = self._build_payload(alert)
        kwargs: dict[str, Any] = {"timeout": httpx.Timeout(self._config.timeout)}
        if self._sync_transport is not None:
            kwargs["transport"] = self._sync_transport

        try:
            with httpx.Client(**kwargs) as client:
                response = client.post(webhook, json=payload)
                if response.status_code >= 400:
                    raise NotificationError(f"Slack webhook returned HTTP {response.status_code}.")
            return True
        except NotificationError:
            raise
        except Exception as exc:
            raise NotificationError(
                f"Slack webhook delivery failed: {redact_text(str(exc), [webhook])}"
            ) from exc

    async def asend(self, alert: AlertEvent) -> bool:
        """Asynchronously post alert payload to Slack webhook."""
        if not self.enabled:
            return False

        webhook = self._validated_webhook(resolve_dns=self._async_transport is None)
        payload = self._build_payload(alert)
        kwargs: dict[str, Any] = {"timeout": httpx.Timeout(self._config.timeout)}
        if self._async_transport is not None:
            kwargs["transport"] = self._async_transport

        try:
            async with httpx.AsyncClient(**kwargs) as client:
                response = await client.post(webhook, json=payload)
                if response.status_code >= 400:
                    raise NotificationError(f"Slack webhook returned HTTP {response.status_code}.")
            return True
        except NotificationError:
            raise
        except Exception as exc:
            raise NotificationError(
                f"Slack webhook delivery failed: {redact_text(str(exc), [webhook])}"
            ) from exc

"""Custom exception hierarchy for EndpointIQ."""

from __future__ import annotations

from typing import Any


class EndpointIQError(Exception):
    """Base exception for all EndpointIQ errors."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class ConfigurationError(EndpointIQError):
    """Raised when configuration loading or validation fails."""


class ValidationError(EndpointIQError):
    """Raised when response or payload validation fails."""


class SecurityError(EndpointIQError):
    """Raised when a security policy (SSRF, URL scheme, redirect) blocks a request."""


class RequestError(EndpointIQError):
    """Raised when an HTTP request fails due to transport or network errors."""


class DNSResolutionError(RequestError):
    """Raised when DNS resolution fails for a target hostname."""


class StorageError(EndpointIQError):
    """Raised when reading or writing monitoring history fails."""


class WorkflowError(EndpointIQError):
    """Raised when a multi-step API workflow encounters an execution error."""


class NotificationError(EndpointIQError):
    """Raised when delivering a notification fails."""

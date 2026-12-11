"""Core Pydantic data models and enums for EndpointIQ."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, PrivateAttr


class HttpMethod(str, Enum):
    """Supported HTTP methods for endpoint checks and workflows."""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"


class HealthStatus(str, Enum):
    """Observed availability/health state of an endpoint."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"


class ErrorCategory(str, Enum):
    """Normalized taxonomy for endpoint check failures."""

    CONNECTION_ERROR = "connection_error"
    DNS_ERROR = "dns_error"
    SSL_ERROR = "ssl_error"
    TIMEOUT = "timeout"
    HTTP_ERROR = "http_error"
    VALIDATION_ERROR = "validation_error"
    SECURITY_ERROR = "security_error"
    UNKNOWN = "unknown"


class TimingMetrics(BaseModel):
    """Clear separation of HTTP wire duration, server-reported time, and total observed time."""

    request_duration_ms: float = Field(ge=0.0)
    server_reported_ms: float | None = Field(default=None, ge=0.0)
    total_observed_ms: float = Field(ge=0.0)


class ValidationResult(BaseModel):
    """Result returned by response validation helpers."""

    is_valid: bool
    errors: list[str] = Field(default_factory=list)
    checked_rules: int = 0

    def __bool__(self) -> bool:
        return self.is_valid


class CheckResult(BaseModel):
    """Outcome of a single endpoint health check."""

    name: str
    url: str
    method: HttpMethod
    expected_status: list[int]
    status_code: int | None = None
    status: HealthStatus
    response_time: float = Field(ge=0.0, description="Primary HTTP request duration in ms.")
    timing: TimingMetrics
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    headers: dict[str, str] = Field(default_factory=dict)
    error: str | None = None
    error_type: ErrorCategory | None = None
    validation_errors: list[str] = Field(default_factory=list)
    attempts: int = Field(default=1, ge=1)
    is_slow: bool = False
    redirect_count: int = Field(default=0, ge=0)

    # Kept strictly in memory; never serialized by model_dump() or persisted by default.
    _response_body: bytes | None = PrivateAttr(default=None)
    _response_text: str | None = PrivateAttr(default=None)
    _response_json: Any = PrivateAttr(default=None)
    _response_json_loaded: bool = PrivateAttr(default=False)

    def set_response_payload(self, body: bytes | None, text: str | None) -> None:
        """Attach transient in-memory response body for optional post-check validation."""
        self._response_body = body
        self._response_text = text
        self._response_json = None
        self._response_json_loaded = False

    @property
    def is_healthy(self) -> bool:
        """Return True only if the endpoint is strictly healthy."""
        return self.status == HealthStatus.HEALTHY

    @property
    def is_up(self) -> bool:
        """Return True if the endpoint responded as healthy or degraded (slow)."""
        return self.status in (HealthStatus.HEALTHY, HealthStatus.DEGRADED)

    @property
    def response_time_ms(self) -> float:
        """Alias for response_time in milliseconds."""
        return self.response_time

    def get_response_text(self) -> str | None:
        """Return transient response text if available in memory."""
        return self._response_text

    def get_response_json(self) -> Any:
        """Parse and return transient JSON response payload, or raise ValueError if invalid."""
        if self._response_json_loaded:
            return self._response_json
        if self._response_text is None:
            raise ValueError("No response body is available for JSON parsing.")
        parsed = json.loads(self._response_text)
        self._response_json = parsed
        self._response_json_loaded = True
        return parsed

    def validate_json(
        self,
        *,
        required_fields: Sequence[str] | None = None,
        field_types: Mapping[str, type[Any] | str | tuple[type[Any] | str, ...]] | None = None,
        expected_values: Mapping[str, Any] | None = None,
        schema: Mapping[str, Any] | None = None,
        custom_validators: Sequence[Callable[[Any], bool | str | Sequence[str] | None]]
        | None = None,
        update_result: bool = True,
    ) -> ValidationResult:
        """Validate the transient JSON response body against field, type, value, or schema rules."""
        from endpointiq.validators.response_validator import ResponseValidator

        return ResponseValidator.validate_check_result(
            self,
            required_fields=required_fields,
            field_types=field_types,
            expected_values=expected_values,
            schema=schema,
            custom_validators=custom_validators,
            update_result=update_result,
        )

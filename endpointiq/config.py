"""Configuration models and YAML loader for EndpointIQ."""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from pydantic import ValidationError as PydanticValidationError

from endpointiq.exceptions import ConfigurationError
from endpointiq.models import HttpMethod
from endpointiq.security import resolve_env_value


class AuthType(str, Enum):
    """Supported authentication strategies."""

    NONE = "none"
    BEARER = "bearer"
    BASIC = "basic"
    API_KEY = "api_key"
    CUSTOM = "custom"


@dataclass
class ResolvedAuth:
    """Resolved runtime authentication headers, query parameters, and tracked secrets."""

    headers: dict[str, str] = field(default_factory=dict)
    query_params: dict[str, str] = field(default_factory=dict)
    secrets: list[str] = field(default_factory=list)


def _resolve_secret(
    direct_value: SecretStr | None,
    env_var_name: str | None,
    label: str,
) -> str | None:
    if direct_value is not None:
        raw = direct_value.get_secret_value()
        resolved = resolve_env_value(raw)
        if resolved is None:
            raise ConfigurationError(f"{label} resolved to empty value.")
        return resolved
    if env_var_name:
        env_val = os.environ.get(env_var_name)
        if env_val is None:
            raise ConfigurationError(
                f"Authentication environment variable '{env_var_name}' for {label} is not set."
            )
        return env_val
    return None


class AuthConfig(BaseModel):
    """Authentication configuration supporting direct or env-loaded credentials."""

    type: AuthType = AuthType.NONE
    token: SecretStr | None = None
    token_env: str | None = None
    username: str | None = None
    username_env: str | None = None
    password: SecretStr | None = None
    password_env: str | None = None
    api_key: SecretStr | None = None
    api_key_env: str | None = None
    header_name: str = "X-API-Key"
    query_param: str | None = None
    prefix: str | None = None
    custom_headers: dict[str, SecretStr] = Field(default_factory=dict)

    def resolve(self) -> ResolvedAuth:
        """Resolve credentials into HTTP headers/params and track secret values."""
        resolved = ResolvedAuth()

        if self.type == AuthType.NONE:
            return resolved

        if self.type == AuthType.BEARER:
            token = _resolve_secret(self.token, self.token_env, "bearer token")
            if not token:
                raise ConfigurationError("Bearer auth requires 'token' or 'token_env'.")
            resolved.headers["Authorization"] = f"Bearer {token}"
            resolved.secrets.append(token)
            return resolved

        if self.type == AuthType.BASIC:
            username = (
                resolve_env_value(self.username)
                if self.username is not None
                else (os.environ.get(self.username_env) if self.username_env else None)
            )
            if self.username_env and username is None:
                raise ConfigurationError(
                    f"Environment variable '{self.username_env}' for username is not set."
                )
            password = _resolve_secret(self.password, self.password_env, "basic password")
            if username is None or password is None:
                raise ConfigurationError(
                    "Basic auth requires both username/username_env and password/password_env."
                )
            encoded = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
            resolved.headers["Authorization"] = f"Basic {encoded}"
            resolved.secrets.extend([password, encoded])
            return resolved

        if self.type == AuthType.API_KEY:
            key = _resolve_secret(self.api_key, self.api_key_env, "API key")
            if not key:
                raise ConfigurationError("API key auth requires 'api_key' or 'api_key_env'.")
            formatted = f"{self.prefix} {key}" if self.prefix else key
            if self.query_param:
                resolved.query_params[self.query_param] = formatted
            else:
                resolved.headers[self.header_name] = formatted
            resolved.secrets.append(key)
            return resolved

        if self.type == AuthType.CUSTOM:
            if not self.custom_headers:
                raise ConfigurationError("Custom auth requires non-empty 'custom_headers'.")
            for header, secret_val in self.custom_headers.items():
                raw = resolve_env_value(secret_val.get_secret_value())
                if raw is None:
                    raise ConfigurationError(f"Custom header '{header}' resolved to empty.")
                resolved.headers[header] = raw
                resolved.secrets.append(raw)
            return resolved

        raise ConfigurationError(f"Unsupported auth type: {self.type}")


class EndpointConfig(BaseModel):
    """Configuration for a single monitored API endpoint."""

    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(min_length=1)
    url: str = Field(min_length=1)
    method: HttpMethod = HttpMethod.GET
    expected_status: int | list[int] = 200
    headers: dict[str, str] = Field(default_factory=dict)
    params: dict[str, Any] = Field(default_factory=dict)
    json_body: Any | None = Field(default=None, alias="json")
    data: dict[str, Any] | None = None
    timeout: float | None = Field(default=None, gt=0)
    retries: int | None = Field(default=None, ge=0, le=10)
    retry_non_idempotent: bool = False
    slow_threshold_ms: float | None = Field(default=None, gt=0)
    auth: AuthConfig | None = None
    enabled: bool = True
    follow_redirects: bool = True
    max_redirects: int = Field(default=5, ge=0, le=20)
    verify_ssl: bool | None = None
    allow_private_networks: bool | None = None
    required_fields: list[str] = Field(default_factory=list)
    field_types: dict[str, str] = Field(default_factory=dict)
    expected_values: dict[str, Any] = Field(default_factory=dict)
    json_schema: dict[str, Any] | None = None

    @field_validator("expected_status")
    @classmethod
    def _validate_status_codes(cls, value: int | list[int]) -> int | list[int]:
        codes = [value] if isinstance(value, int) else value
        if not codes:
            raise ValueError("expected_status must contain at least one HTTP status code.")
        for code in codes:
            if not (100 <= code <= 599):
                raise ValueError(f"Invalid HTTP status code {code}; must be between 100 and 599.")
        return value

    @property
    def expected_status_codes(self) -> list[int]:
        """Return expected status codes normalized as a list of integers."""
        if isinstance(self.expected_status, int):
            return [self.expected_status]
        return list(self.expected_status)


class ProjectConfig(BaseModel):
    """Project metadata block."""

    name: str = "EndpointIQ"


class MonitoringConfig(BaseModel):
    """Global monitoring and retry defaults."""

    interval: float = Field(default=60.0, gt=0)
    timeout: float = Field(default=10.0, gt=0)
    retries: int = Field(default=0, ge=0, le=10)
    retry_delay: float = Field(default=0.5, ge=0)
    retry_backoff: float = Field(default=2.0, ge=1.0)
    retry_non_idempotent: bool = False
    concurrency: int = Field(default=5, ge=1, le=100)


class PerformanceConfig(BaseModel):
    """Performance threshold settings."""

    slow_threshold_ms: float = Field(default=1000.0, gt=0)


class StorageConfig(BaseModel):
    """Persistence configuration."""

    type: str = "sqlite"
    path: str = "./endpointiq.db"
    enabled: bool = False
    retention_days: int = Field(default=30, ge=1)


class SecurityConfig(BaseModel):
    """Global security and SSRF protection defaults."""

    verify_ssl: bool = True
    allow_private_networks: bool = False
    allowed_hosts: list[str] = Field(default_factory=list)
    allow_url_credentials: bool = False


class NotificationTriggerConfig(BaseModel):
    """Configuration governing when alerts trigger and how duplicates are suppressed."""

    on_unavailable: bool = True
    on_repeated_errors: bool = True
    repeated_error_threshold: int = Field(default=3, ge=1)
    on_slow_response: bool = True
    slow_threshold_ms: float | None = Field(default=None, gt=0)
    on_recovery: bool = True
    cooldown_seconds: float = Field(default=300.0, ge=0.0)


class EmailNotificationConfig(BaseModel):
    """Configuration for SMTP email alert notifications."""

    enabled: bool = False
    smtp_host: str = Field(default="localhost", min_length=1)
    smtp_port: int = Field(default=587, ge=1, le=65535)
    username: str | None = None
    username_env: str | None = None
    password: SecretStr | None = None
    password_env: str | None = None
    from_addr: str = Field(default="endpointiq@localhost", min_length=3)
    to_addrs: list[str] = Field(default_factory=list)
    use_tls: bool = True
    use_ssl: bool = False
    timeout: float = Field(default=10.0, gt=0)

    def resolve_auth(self) -> tuple[str | None, str | None]:
        """Resolve SMTP username and password from direct values or environment variables."""
        user = resolve_env_value(self.username) if self.username is not None else None
        if user is None and self.username_env:
            user = os.environ.get(self.username_env)
            if user is None:
                raise ConfigurationError(f"SMTP username env var '{self.username_env}' is not set.")

        pwd: str | None = None
        if self.password is not None:
            pwd = resolve_env_value(self.password.get_secret_value())
        elif self.password_env:
            pwd = os.environ.get(self.password_env)
            if pwd is None:
                raise ConfigurationError(f"SMTP password env var '{self.password_env}' is not set.")
        return user, pwd


class SlackNotificationConfig(BaseModel):
    """Configuration for Slack Incoming Webhook alerts."""

    enabled: bool = False
    webhook_url: SecretStr | None = None
    webhook_url_env: str | None = None
    channel: str | None = None
    username: str = "EndpointIQ"
    timeout: float = Field(default=10.0, gt=0)
    allow_private_networks: bool = False

    def resolve_webhook_url(self) -> str:
        """Resolve and validate the Slack webhook URL without exposing it in exceptions."""
        raw: str | None = None
        if self.webhook_url is not None:
            raw = resolve_env_value(self.webhook_url.get_secret_value())
        elif self.webhook_url_env:
            raw = os.environ.get(self.webhook_url_env)
            if raw is None:
                raise ConfigurationError(
                    f"Slack webhook env var '{self.webhook_url_env}' is not set."
                )
        if not raw:
            raise ConfigurationError(
                "Slack notification requires 'webhook_url' or 'webhook_url_env'."
            )
        return raw


class NotificationsConfig(BaseModel):
    """Top-level notification triggers and channel configurations."""

    triggers: NotificationTriggerConfig = Field(default_factory=NotificationTriggerConfig)
    email: EmailNotificationConfig | None = None
    slack: SlackNotificationConfig | None = None


class EndpointIQConfig(BaseModel):
    """Top-level configuration schema for EndpointIQ."""

    project: ProjectConfig = Field(default_factory=ProjectConfig)
    monitoring: MonitoringConfig = Field(default_factory=MonitoringConfig)
    performance: PerformanceConfig = Field(default_factory=PerformanceConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    notifications: NotificationsConfig = Field(default_factory=NotificationsConfig)
    endpoints: list[EndpointConfig] = Field(default_factory=list)

    @classmethod
    def from_yaml(cls, path: str | Path) -> EndpointIQConfig:
        """Load and validate an EndpointIQ YAML configuration file."""
        config_path = Path(path)
        if not config_path.exists():
            raise ConfigurationError(f"Configuration file not found: {config_path}")
        try:
            raw_text = config_path.read_text(encoding="utf-8")
            parsed = yaml.safe_load(raw_text)
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigurationError(f"Failed to parse YAML file '{config_path}': {exc}") from exc

        if parsed is None:
            parsed = {}
        if not isinstance(parsed, dict):
            raise ConfigurationError(
                f"Invalid configuration root in '{config_path}': expected a YAML mapping."
            )

        try:
            return cls.model_validate(parsed)
        except PydanticValidationError as exc:
            raise ConfigurationError(f"Invalid configuration in '{config_path}': {exc}") from exc

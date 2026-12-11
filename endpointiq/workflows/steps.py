"""Workflow step definitions, YAML loader, and execution report models."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic import ValidationError as PydanticValidationError

from endpointiq.config import AuthConfig, SecurityConfig
from endpointiq.exceptions import ConfigurationError
from endpointiq.models import HttpMethod


class StepStatus(str, Enum):
    """Execution status of an individual workflow step."""

    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"


class WorkflowStepConfig(BaseModel):
    """Configuration for a single step inside a multi-step API workflow."""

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
    auth: AuthConfig | None = None
    follow_redirects: bool = True
    max_redirects: int = Field(default=5, ge=0, le=20)
    verify_ssl: bool | None = None
    allow_private_networks: bool | None = None
    extract: dict[str, str] = Field(default_factory=dict)
    required_fields: list[str] = Field(default_factory=list)
    field_types: dict[str, str] = Field(default_factory=dict)
    expected_values: dict[str, Any] = Field(default_factory=dict)
    json_schema: dict[str, Any] | None = None
    continue_on_failure: bool | None = None

    @field_validator("expected_status")
    @classmethod
    def _validate_status(cls, value: int | list[int]) -> int | list[int]:
        codes = [value] if isinstance(value, int) else value
        if not codes:
            raise ValueError("expected_status must not be empty.")
        for code in codes:
            if not (100 <= code <= 599):
                raise ValueError(f"Invalid HTTP status code: {code}.")
        return value

    @property
    def expected_status_codes(self) -> list[int]:
        return (
            [self.expected_status]
            if isinstance(self.expected_status, int)
            else list(self.expected_status)
        )


class WorkflowDefinition(BaseModel):
    """Complete multi-step API workflow definition loadable from YAML or Python."""

    name: str = Field(default="API Workflow", min_length=1)
    description: str = ""
    variables: dict[str, Any] = Field(default_factory=dict)
    secret_variables: list[str] = Field(default_factory=list)
    stop_on_failure: bool = True
    timeout: float = Field(default=10.0, gt=0)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    steps: list[WorkflowStepConfig] = Field(min_length=1)

    @classmethod
    def from_yaml(cls, path: str | Path) -> WorkflowDefinition:
        """Load and validate a multi-step workflow definition from YAML."""
        wf_path = Path(path)
        if not wf_path.exists():
            raise ConfigurationError(f"Workflow file not found: {wf_path}")
        try:
            parsed = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigurationError(f"Failed to parse workflow YAML '{wf_path}': {exc}") from exc

        if not isinstance(parsed, dict):
            raise ConfigurationError(
                f"Invalid workflow root in '{wf_path}': expected a YAML mapping."
            )

        # Convenience: allow top-level `workflow:` wrapper or flat mapping
        if "workflow" in parsed and isinstance(parsed["workflow"], dict) and "steps" not in parsed:
            parsed = parsed["workflow"]

        try:
            return cls.model_validate(parsed)
        except PydanticValidationError as exc:
            raise ConfigurationError(f"Invalid workflow definition in '{wf_path}': {exc}") from exc


class WorkflowStepResult(BaseModel):
    """Execution outcome of a single workflow step."""

    step_index: int = Field(ge=1)
    step_name: str
    method: HttpMethod
    url: str
    status: StepStatus
    expected_status: list[int]
    status_code: int | None = None
    duration_ms: float = Field(ge=0.0)
    extracted_variables: dict[str, Any] = Field(default_factory=dict)
    validation_errors: list[str] = Field(default_factory=list)
    error: str | None = None


class WorkflowReport(BaseModel):
    """Aggregate report produced after running a multi-step workflow."""

    workflow_name: str
    success: bool
    total_steps: int = Field(ge=0)
    passed_steps: int = Field(ge=0)
    failed_steps: int = Field(ge=0)
    skipped_steps: int = Field(ge=0)
    total_duration_ms: float = Field(ge=0.0)
    steps: list[WorkflowStepResult] = Field(default_factory=list)
    variables: dict[str, Any] = Field(default_factory=dict)
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

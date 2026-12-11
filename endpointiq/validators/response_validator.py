"""Unified response validation framework combining status, JSON, schema, and custom rules."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from endpointiq.models import ErrorCategory, HealthStatus, ValidationResult
from endpointiq.validators.json_validator import (
    validate_expected_values,
    validate_field_types,
    validate_required_fields,
)
from endpointiq.validators.schema_validator import validate_json_schema

if TYPE_CHECKING:
    from endpointiq.models import CheckResult

CustomValidatorFn = Callable[[Any], bool | str | Sequence[str] | None]


def _run_custom_validator(data: Any, fn: CustomValidatorFn, index: int) -> list[str]:
    try:
        outcome = fn(data)
    except Exception as exc:
        name = getattr(fn, "__name__", f"custom_validator_{index}")
        return [f"Custom validator '{name}' raised error: {exc}"]

    if outcome is None or outcome is True:
        return []
    if outcome is False:
        name = getattr(fn, "__name__", f"custom_validator_{index}")
        return [f"Custom validator '{name}' returned False."]
    if isinstance(outcome, str):
        return [outcome] if outcome else []
    return [str(item) for item in outcome if str(item)]


class ResponseValidator:
    """Composable validator for HTTP status codes and JSON payloads."""

    @staticmethod
    def validate_status(
        status_code: int | None,
        expected_status: int | Sequence[int],
    ) -> ValidationResult:
        """Verify HTTP status code matches expected code(s)."""
        expected = [expected_status] if isinstance(expected_status, int) else list(expected_status)
        if status_code is None:
            return ValidationResult(
                is_valid=False,
                errors=["No HTTP status code received."],
                checked_rules=1,
            )
        if status_code not in expected:
            expected_str = ", ".join(str(code) for code in expected)
            return ValidationResult(
                is_valid=False,
                errors=[f"Expected HTTP status [{expected_str}], got {status_code}."],
                checked_rules=1,
            )
        return ValidationResult(is_valid=True, errors=[], checked_rules=1)

    @staticmethod
    def validate_json(
        payload: Any,
        *,
        required_fields: Sequence[str] | None = None,
        field_types: Mapping[str, type[Any] | str | tuple[type[Any] | str, ...]] | None = None,
        expected_values: Mapping[str, Any] | None = None,
        schema: Mapping[str, Any] | None = None,
        custom_validators: Sequence[CustomValidatorFn] | None = None,
    ) -> ValidationResult:
        """Parse (if string/bytes) and validate JSON against declarative and custom rules."""
        parsed = payload
        if isinstance(payload, (bytes, bytearray)):
            try:
                parsed = json.loads(payload.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return ValidationResult(
                    is_valid=False,
                    errors=[f"Invalid JSON response: {exc}"],
                    checked_rules=1,
                )
        elif isinstance(payload, str):
            if not payload.strip():
                return ValidationResult(
                    is_valid=False,
                    errors=["Response body is empty; expected valid JSON."],
                    checked_rules=1,
                )
            try:
                parsed = json.loads(payload)
            except json.JSONDecodeError as exc:
                return ValidationResult(
                    is_valid=False,
                    errors=[f"Invalid JSON response: {exc}"],
                    checked_rules=1,
                )

        errors: list[str] = []
        rules_checked = 1  # JSON parseability / structure check

        if required_fields:
            rules_checked += len(required_fields)
            errors.extend(validate_required_fields(parsed, required_fields))

        if field_types:
            rules_checked += len(field_types)
            try:
                errors.extend(validate_field_types(parsed, field_types))
            except ValueError as exc:
                errors.append(str(exc))

        if expected_values:
            rules_checked += len(expected_values)
            errors.extend(validate_expected_values(parsed, expected_values))

        if schema is not None:
            rules_checked += 1
            errors.extend(validate_json_schema(parsed, schema))

        if custom_validators:
            for idx, fn in enumerate(custom_validators):
                rules_checked += 1
                errors.extend(_run_custom_validator(parsed, fn, idx))

        return ValidationResult(
            is_valid=len(errors) == 0,
            errors=errors,
            checked_rules=rules_checked,
        )

    @classmethod
    def validate_check_result(
        cls,
        result: CheckResult,
        *,
        required_fields: Sequence[str] | None = None,
        field_types: Mapping[str, type[Any] | str | tuple[type[Any] | str, ...]] | None = None,
        expected_values: Mapping[str, Any] | None = None,
        schema: Mapping[str, Any] | None = None,
        custom_validators: Sequence[CustomValidatorFn] | None = None,
        update_result: bool = True,
    ) -> ValidationResult:
        """Validate the transient response body attached to a CheckResult."""
        raw_text = result.get_response_text()
        if raw_text is None:
            validation = ValidationResult(
                is_valid=False,
                errors=["No response body is available to validate as JSON."],
                checked_rules=1,
            )
        else:
            validation = cls.validate_json(
                raw_text,
                required_fields=required_fields,
                field_types=field_types,
                expected_values=expected_values,
                schema=schema,
                custom_validators=custom_validators,
            )

        if update_result and not validation.is_valid:
            for err in validation.errors:
                if err not in result.validation_errors:
                    result.validation_errors.append(err)
            if result.error_type is None:
                result.error_type = ErrorCategory.VALIDATION_ERROR
            if result.error is None:
                result.error = "; ".join(validation.errors)
            result.status = HealthStatus.UNHEALTHY

        return validation

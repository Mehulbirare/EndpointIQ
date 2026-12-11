"""JSON payload validators for required fields, field data types, and expected values."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

MISSING = object()
_INDEX_TOKEN_RE = re.compile(r"^([^\[\]]+)(?:\[(\d+)\])?$")

_TYPE_ALIASES: dict[str, type[Any] | tuple[type[Any], ...]] = {
    "str": str,
    "string": str,
    "int": int,
    "integer": int,
    "float": float,
    "number": (int, float),
    "bool": bool,
    "boolean": bool,
    "list": list,
    "array": list,
    "dict": dict,
    "object": dict,
    "null": type(None),
    "none": type(None),
}


def extract_dot_path(data: Any, path: str) -> Any:
    """Resolve dot/bracket path (e.g. 'user.profile.email' or 'items[0].id') or MISSING."""
    if not path:
        return MISSING

    current = data
    for raw_segment in path.split("."):
        match = _INDEX_TOKEN_RE.match(raw_segment)
        if match is None:
            # Handle pure bracket index like "[0]" or fallback key lookup
            if raw_segment.startswith("[") and raw_segment.endswith("]"):
                idx_str = raw_segment[1:-1]
                if not idx_str.isdigit() or not isinstance(current, list):
                    return MISSING
                idx = int(idx_str)
                if idx >= len(current):
                    return MISSING
                current = current[idx]
                continue
            return MISSING

        key, bracket_idx = match.group(1), match.group(2)
        if isinstance(current, Mapping):
            if key not in current:
                return MISSING
            current = current[key]
        elif isinstance(current, list) and key.isdigit() and bracket_idx is None:
            idx = int(key)
            if idx >= len(current):
                return MISSING
            current = current[idx]
        else:
            return MISSING

        if bracket_idx is not None:
            if not isinstance(current, list):
                return MISSING
            idx = int(bracket_idx)
            if idx >= len(current):
                return MISSING
            current = current[idx]

    return current


def _resolve_type_spec(
    type_spec: type[Any] | str | tuple[type[Any] | str, ...],
) -> tuple[type[Any], ...]:
    if isinstance(type_spec, str):
        key = type_spec.strip().lower()
        if key not in _TYPE_ALIASES:
            raise ValueError(f"Unsupported type specifier '{type_spec}'.")
        resolved = _TYPE_ALIASES[key]
        return resolved if isinstance(resolved, tuple) else (resolved,)

    if isinstance(type_spec, type):
        return (type_spec,)

    if isinstance(type_spec, tuple):
        collected: list[type[Any]] = []
        for item in type_spec:
            collected.extend(_resolve_type_spec(item))
        return tuple(collected)

    raise ValueError(f"Unsupported type specifier: {type_spec!r}")


def _matches_expected_type(value: Any, allowed_types: tuple[type[Any], ...]) -> bool:
    # In Python bool is a subclass of int; treat them as distinct JSON types.
    if isinstance(value, bool):
        return bool in allowed_types
    return isinstance(value, allowed_types)


def _format_type_names(allowed_types: tuple[type[Any], ...]) -> str:
    return " | ".join(t.__name__ for t in allowed_types)


def validate_required_fields(data: Any, required_fields: Sequence[str]) -> list[str]:
    """Check that all required keys or dot-paths exist in the JSON payload."""
    if not required_fields:
        return []
    if not isinstance(data, (Mapping, list)):
        return [f"Cannot validate required fields on JSON value of type {type(data).__name__}."]

    errors: list[str] = []
    for field_path in required_fields:
        if extract_dot_path(data, field_path) is MISSING:
            errors.append(f"Missing required field: '{field_path}'.")
    return errors


def validate_field_types(
    data: Any,
    field_types: Mapping[str, type[Any] | str | tuple[type[Any] | str, ...]],
) -> list[str]:
    """Validate runtime types for specified JSON fields or dot-paths."""
    if not field_types:
        return []
    if not isinstance(data, (Mapping, list)):
        return [f"Cannot validate field types on JSON value of type {type(data).__name__}."]

    errors: list[str] = []
    for field_path, spec in field_types.items():
        value = extract_dot_path(data, field_path)
        if value is MISSING:
            errors.append(f"Missing field for type check: '{field_path}'.")
            continue
        allowed = _resolve_type_spec(spec)
        if not _matches_expected_type(value, allowed):
            errors.append(
                f"Field '{field_path}' expected type {_format_type_names(allowed)}, "
                f"got {type(value).__name__}."
            )
    return errors


def validate_expected_values(data: Any, expected_values: Mapping[str, Any]) -> list[str]:
    """Validate that specified JSON fields match their expected values."""
    if not expected_values:
        return []
    if not isinstance(data, (Mapping, list)):
        return [f"Cannot validate expected values on JSON value of type {type(data).__name__}."]

    errors: list[str] = []
    for field_path, expected in expected_values.items():
        actual = extract_dot_path(data, field_path)
        if actual is MISSING:
            errors.append(f"Missing field for value check: '{field_path}'.")
            continue
        # Guard against Python's `1 == True` and `0 == False`.
        if isinstance(actual, bool) != isinstance(expected, bool) or actual != expected:
            errors.append(f"Field '{field_path}' expected value {expected!r}, got {actual!r}.")
    return errors

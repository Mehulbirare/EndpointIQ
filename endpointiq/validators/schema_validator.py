"""JSON Schema validator backed by the jsonschema library."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from jsonschema import SchemaError as JsonSchemaDefinitionError
from jsonschema.validators import validator_for


def validate_json_schema(data: Any, schema: Mapping[str, Any]) -> list[str]:
    """Validate a JSON payload against a JSON Schema definition, returning readable errors."""
    schema_dict = dict(schema)
    try:
        validator_cls = validator_for(schema_dict)
        validator_cls.check_schema(schema_dict)
    except JsonSchemaDefinitionError as exc:
        return [f"Invalid JSON Schema definition: {exc.message}"]

    validator = validator_cls(schema_dict)
    raw_errors = sorted(validator.iter_errors(data), key=lambda err: list(err.path))

    formatted: list[str] = []
    for err in raw_errors:
        if err.path:
            location = ".".join(str(part) for part in err.path)
            formatted.append(f"Schema validation failed at '{location}': {err.message}")
        else:
            formatted.append(f"Schema validation failed: {err.message}")
    return formatted

"""Workflow variable management, template interpolation, and response value extraction."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from typing import Any

from endpointiq.exceptions import WorkflowError
from endpointiq.security import REDACTED, is_sensitive_key
from endpointiq.validators.json_validator import MISSING, extract_dot_path

_EXACT_VAR_RE = re.compile(r"^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}$")
_INLINE_VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_MISSING = object()


class VariableStore:
    """Stores workflow variables, interpolates templates, and masks secrets in reports."""

    def __init__(
        self,
        initial: Mapping[str, Any] | None = None,
        *,
        secret_keys: Sequence[str] = (),
    ) -> None:
        self._values: dict[str, Any] = {}
        self._secret_keys: set[str] = {k for k in secret_keys}
        if initial:
            for key, value in initial.items():
                self.set(key, value)

    def mark_secret(self, key: str) -> None:
        """Explicitly mark a variable name as secret so its value is redacted in reports."""
        self._secret_keys.add(key)

    def is_secret(self, key: str) -> bool:
        """Return True if variable should be redacted in output/reports."""
        return key in self._secret_keys or is_sensitive_key(key)

    def set(self, key: str, value: Any, *, secret: bool | None = None) -> None:
        """Store or overwrite a workflow variable."""
        self._values[key] = value
        if secret is True or (secret is None and is_sensitive_key(key)):
            self._secret_keys.add(key)

    def get(self, key: str, default: Any = _MISSING) -> Any:
        """Retrieve a variable value or raise WorkflowError if undefined."""
        if key in self._values:
            return self._values[key]
        if default is not _MISSING:
            return default
        raise WorkflowError(f"Undefined workflow variable: '{key}'.")

    def secret_values(self) -> list[str]:
        """Return non-empty string representations of secret variables for text redaction."""
        secrets: list[str] = []
        for key in self._secret_keys:
            if key in self._values and self._values[key] is not None:
                val = str(self._values[key])
                if val:
                    secrets.append(val)
        return secrets

    def as_dict(self, *, redact_secrets: bool = True) -> dict[str, Any]:
        """Return a shallow copy of variables, masking secrets when requested."""
        if not redact_secrets:
            return dict(self._values)
        return {
            key: (REDACTED if self.is_secret(key) else value) for key, value in self._values.items()
        }

    def render_string(self, template: str) -> Any:
        """Interpolate `{{var}}` and `${ENV}` placeholders inside a string."""
        exact = _EXACT_VAR_RE.match(template.strip())
        if exact and template == template.strip():
            return self.get(exact.group(1))

        def _replace_var(match: re.Match[str]) -> str:
            var_name = match.group(1)
            return str(self.get(var_name))

        def _replace_env(match: re.Match[str]) -> str:
            env_name = match.group(1)
            val = os.environ.get(env_name)
            if val is None:
                raise WorkflowError(f"Referenced environment variable '{env_name}' is not set.")
            return val

        rendered = _INLINE_VAR_RE.sub(_replace_var, template)
        rendered = _ENV_VAR_RE.sub(_replace_env, rendered)
        return rendered

    def render_value(self, value: Any) -> Any:
        """Recursively render variables across dicts, lists, and strings."""
        if isinstance(value, str):
            return self.render_string(value)
        if isinstance(value, list):
            return [self.render_value(item) for item in value]
        if isinstance(value, Mapping):
            return {
                (self.render_string(k) if isinstance(k, str) else k): self.render_value(v)
                for k, v in value.items()
            }
        return value


def _lookup_header(headers: Mapping[str, str], target_name: str) -> str | None:
    lowered_target = target_name.strip().lower()
    for k, v in headers.items():
        if k.lower() == lowered_target:
            return v
    return None


def extract_response_values(
    *,
    json_data: Any,
    headers: Mapping[str, str],
    status_code: int,
    rules: Mapping[str, str],
) -> dict[str, Any]:
    """Extract workflow variables from response JSON body, headers, or status code."""
    extracted: dict[str, Any] = {}
    for var_name, expr in rules.items():
        path = expr.strip()
        if path in ("status", "status_code"):
            extracted[var_name] = status_code
            continue

        if path.startswith("header.") or path.startswith("headers."):
            header_name = path.split(".", 1)[1]
            header_val = _lookup_header(headers, header_name)
            if header_val is None:
                raise WorkflowError(
                    f"Failed to extract '{var_name}': header '{header_name}' not found."
                )
            extracted[var_name] = header_val
            continue

        clean_path = path
        if clean_path.startswith("$."):
            clean_path = clean_path[2:]
        elif clean_path.startswith("body."):
            clean_path = clean_path[5:]

        val = extract_dot_path(json_data, clean_path)
        if val is MISSING:
            raise WorkflowError(f"Failed to extract variable '{var_name}' using path '{expr}'.")
        extracted[var_name] = val

    return extracted

"""Sequential multi-step API workflow execution engine (sync and async)."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from typing import Any

import httpx

from endpointiq.config import EndpointConfig, SecurityConfig
from endpointiq.core.client import (
    AsyncHttpClient,
    HttpResponseData,
    SyncHttpClient,
    classify_request_exception,
)
from endpointiq.exceptions import WorkflowError
from endpointiq.models import HttpMethod
from endpointiq.security import REDACTED, redact_text, redact_url
from endpointiq.validators.response_validator import ResponseValidator
from endpointiq.workflows.steps import (
    StepStatus,
    WorkflowDefinition,
    WorkflowReport,
    WorkflowStepConfig,
    WorkflowStepResult,
)
from endpointiq.workflows.variables import VariableStore, extract_response_values


def _build_step_endpoint(
    step: WorkflowStepConfig,
    store: VariableStore,
    default_timeout: float,
) -> EndpointConfig:
    rendered_url = str(store.render_value(step.url))
    rendered_headers = {str(k): str(v) for k, v in store.render_value(step.headers).items()}
    rendered_params = store.render_value(step.params)
    rendered_json = store.render_value(step.json_body) if step.json_body is not None else None
    rendered_data = store.render_value(step.data) if step.data is not None else None

    return EndpointConfig(
        name=step.name,
        url=rendered_url,
        method=step.method,
        expected_status=step.expected_status,
        headers=rendered_headers,
        params=rendered_params,
        json=rendered_json,
        data=rendered_data,
        timeout=step.timeout or default_timeout,
        auth=step.auth,
        follow_redirects=step.follow_redirects,
        max_redirects=step.max_redirects,
        verify_ssl=step.verify_ssl,
        allow_private_networks=step.allow_private_networks,
    )


def _evaluate_step_response(
    step: WorkflowStepConfig,
    step_index: int,
    rendered_url: str,
    response: HttpResponseData,
    store: VariableStore,
    duration_ms: float,
    secrets: list[str],
) -> WorkflowStepResult:
    expected = step.expected_status_codes
    status_validation = ResponseValidator.validate_status(response.status_code, expected)
    errors: list[str] = list(status_validation.errors)

    parsed_json: Any = None
    json_parse_error: str | None = None
    needs_json = bool(
        step.extract
        or step.required_fields
        or step.field_types
        or step.expected_values
        or step.json_schema is not None
    )
    if needs_json:
        # Check if any extract rule needs JSON body
        needs_json_body = bool(
            step.required_fields
            or step.field_types
            or step.expected_values
            or step.json_schema is not None
            or any(
                not (
                    expr.strip() in ("status", "status_code")
                    or expr.strip().startswith(("header.", "headers."))
                )
                for expr in step.extract.values()
            )
        )
        if needs_json_body:
            try:
                parsed_json = json.loads(response.text)
            except (json.JSONDecodeError, ValueError) as exc:
                json_parse_error = f"Invalid JSON response: {exc}"
                if (
                    step.required_fields
                    or step.field_types
                    or step.expected_values
                    or step.json_schema is not None
                ):
                    errors.append(json_parse_error)

    if (
        status_validation.is_valid
        and (
            step.required_fields
            or step.field_types
            or step.expected_values
            or step.json_schema is not None
        )
        and parsed_json is not None
    ):
        rendered_expected_values = (
            store.render_value(step.expected_values) if step.expected_values else None
        )
        val_res = ResponseValidator.validate_json(
            parsed_json,
            required_fields=step.required_fields or None,
            field_types=step.field_types or None,
            expected_values=rendered_expected_values,
            schema=step.json_schema,
        )
        errors.extend(val_res.errors)

    extracted_display: dict[str, Any] = {}
    if status_validation.is_valid and step.extract:
        try:
            if json_parse_error is not None and any(
                not (
                    expr.strip() in ("status", "status_code")
                    or expr.strip().startswith(("header.", "headers."))
                )
                for expr in step.extract.values()
            ):
                raise WorkflowError(json_parse_error)

            extracted = extract_response_values(
                json_data=parsed_json,
                headers=response.raw_headers or response.headers,
                status_code=response.status_code,
                rules=step.extract,
            )
            for k, v in extracted.items():
                store.set(k, v)
                extracted_display[k] = REDACTED if store.is_secret(k) else v
        except WorkflowError as exc:
            errors.append(redact_text(str(exc), secrets + store.secret_values()))

    passed = len(errors) == 0
    return WorkflowStepResult(
        step_index=step_index,
        step_name=step.name,
        method=step.method,
        url=redact_url(rendered_url),
        status=StepStatus.PASSED if passed else StepStatus.FAILED,
        expected_status=expected,
        status_code=response.status_code,
        duration_ms=round(duration_ms, 3),
        extracted_variables=extracted_display,
        validation_errors=errors,
        error="; ".join(errors) if errors else None,
    )


def _should_stop_after_failure(workflow: WorkflowDefinition, step: WorkflowStepConfig) -> bool:
    if step.continue_on_failure is True:
        return False
    if step.continue_on_failure is False:
        return True
    return workflow.stop_on_failure


class WorkflowBuilder:
    """Fluent Python builder for creating multi-step API workflows."""

    def __init__(
        self,
        name: str = "API Workflow",
        *,
        description: str = "",
        variables: dict[str, Any] | None = None,
        secret_variables: list[str] | None = None,
        stop_on_failure: bool = True,
        timeout: float = 10.0,
        security: SecurityConfig | None = None,
    ) -> None:
        self._name = name
        self._description = description
        self._variables = dict(variables or {})
        self._secret_variables = list(secret_variables or [])
        self._stop_on_failure = stop_on_failure
        self._timeout = timeout
        self._security = security or SecurityConfig()
        self._steps: list[WorkflowStepConfig] = []

    def add_step(
        self,
        name: str,
        url: str,
        *,
        method: HttpMethod | str = HttpMethod.GET,
        expected_status: int | list[int] = 200,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json: Any | None = None,
        data: dict[str, Any] | None = None,
        extract: dict[str, str] | None = None,
        required_fields: list[str] | None = None,
        field_types: dict[str, str] | None = None,
        expected_values: dict[str, Any] | None = None,
        json_schema: dict[str, Any] | None = None,
        continue_on_failure: bool | None = None,
        allow_private_networks: bool | None = None,
    ) -> WorkflowBuilder:
        """Append a step to the workflow definition."""
        self._steps.append(
            WorkflowStepConfig(
                name=name,
                url=url,
                method=HttpMethod(method.upper()) if isinstance(method, str) else method,
                expected_status=expected_status,
                headers=headers or {},
                params=params or {},
                json=json,
                data=data,
                extract=extract or {},
                required_fields=required_fields or [],
                field_types=field_types or {},
                expected_values=expected_values or {},
                json_schema=json_schema,
                continue_on_failure=continue_on_failure,
                allow_private_networks=allow_private_networks,
            )
        )
        return self

    def build(self) -> WorkflowDefinition:
        """Finalize and validate the WorkflowDefinition."""
        return WorkflowDefinition(
            name=self._name,
            description=self._description,
            variables=self._variables,
            secret_variables=self._secret_variables,
            stop_on_failure=self._stop_on_failure,
            timeout=self._timeout,
            security=self._security,
            steps=self._steps,
        )


class WorkflowEngine:
    """Executes sequential multi-step API workflows synchronously or asynchronously."""

    def __init__(
        self,
        *,
        security: SecurityConfig | None = None,
        sync_transport: httpx.BaseTransport | None = None,
        async_transport: httpx.AsyncBaseTransport | None = None,
        dns_resolver: Callable[[str, int], list[str]] | None = None,
    ) -> None:
        self._default_security = security
        self._sync_transport = sync_transport
        self._async_transport = async_transport
        self._dns_resolver = dns_resolver

    def _effective_security(self, workflow: WorkflowDefinition) -> SecurityConfig:
        if self._default_security is None:
            return workflow.security
        merged = workflow.security.model_copy(deep=True)
        if self._default_security.allow_private_networks:
            merged.allow_private_networks = True
        if not self._default_security.verify_ssl:
            merged.verify_ssl = False
        if self._default_security.allowed_hosts:
            merged.allowed_hosts = list(
                set(merged.allowed_hosts) | set(self._default_security.allowed_hosts)
            )
        return merged

    def run(
        self,
        workflow: WorkflowDefinition,
        *,
        variables: Mapping[str, Any] | None = None,
    ) -> WorkflowReport:
        """Run a multi-step API workflow synchronously."""
        started_at = datetime.now(timezone.utc)
        t_total = time.perf_counter()

        store = VariableStore(workflow.variables, secret_keys=workflow.secret_variables)
        if variables:
            for k, v in variables.items():
                store.set(k, v)

        client = SyncHttpClient(
            timeout=workflow.timeout,
            security=self._effective_security(workflow),
            transport=self._sync_transport,
            dns_resolver=self._dns_resolver,
        )
        step_results: list[WorkflowStepResult] = []
        aborted = False

        try:
            for idx, step in enumerate(workflow.steps, start=1):
                if aborted:
                    step_results.append(
                        WorkflowStepResult(
                            step_index=idx,
                            step_name=step.name,
                            method=step.method,
                            url=redact_url(step.url),
                            status=StepStatus.SKIPPED,
                            expected_status=step.expected_status_codes,
                            duration_ms=0.0,
                            error="Skipped because an earlier step failed.",
                        )
                    )
                    continue

                t_step = time.perf_counter()
                rendered_url = step.url
                secrets: list[str] = []
                try:
                    ep = _build_step_endpoint(step, store, workflow.timeout)
                    rendered_url = ep.url
                    response, secrets = client.send(ep)
                    duration_ms = (time.perf_counter() - t_step) * 1000.0
                    res = _evaluate_step_response(
                        step, idx, rendered_url, response, store, duration_ms, secrets
                    )
                except Exception as exc:
                    duration_ms = (time.perf_counter() - t_step) * 1000.0
                    _, msg = classify_request_exception(exc, secrets + store.secret_values())
                    res = WorkflowStepResult(
                        step_index=idx,
                        step_name=step.name,
                        method=step.method,
                        url=redact_url(rendered_url),
                        status=StepStatus.FAILED,
                        expected_status=step.expected_status_codes,
                        duration_ms=round(duration_ms, 3),
                        error=msg,
                    )

                step_results.append(res)
                if res.status == StepStatus.FAILED and _should_stop_after_failure(workflow, step):
                    aborted = True
        finally:
            client.close()

        completed_at = datetime.now(timezone.utc)
        total_ms = round((time.perf_counter() - t_total) * 1000.0, 3)
        return _build_workflow_report(
            workflow, step_results, store, total_ms, started_at, completed_at
        )

    async def arun(
        self,
        workflow: WorkflowDefinition,
        *,
        variables: Mapping[str, Any] | None = None,
    ) -> WorkflowReport:
        """Run a multi-step API workflow asynchronously."""
        started_at = datetime.now(timezone.utc)
        t_total = time.perf_counter()

        store = VariableStore(workflow.variables, secret_keys=workflow.secret_variables)
        if variables:
            for k, v in variables.items():
                store.set(k, v)

        client = AsyncHttpClient(
            timeout=workflow.timeout,
            security=self._effective_security(workflow),
            transport=self._async_transport,
            dns_resolver=self._dns_resolver,
        )
        step_results: list[WorkflowStepResult] = []
        aborted = False

        try:
            for idx, step in enumerate(workflow.steps, start=1):
                if aborted:
                    step_results.append(
                        WorkflowStepResult(
                            step_index=idx,
                            step_name=step.name,
                            method=step.method,
                            url=redact_url(step.url),
                            status=StepStatus.SKIPPED,
                            expected_status=step.expected_status_codes,
                            duration_ms=0.0,
                            error="Skipped because an earlier step failed.",
                        )
                    )
                    continue

                t_step = time.perf_counter()
                rendered_url = step.url
                secrets: list[str] = []
                try:
                    ep = _build_step_endpoint(step, store, workflow.timeout)
                    rendered_url = ep.url
                    response, secrets = await client.send(ep)
                    duration_ms = (time.perf_counter() - t_step) * 1000.0
                    res = _evaluate_step_response(
                        step, idx, rendered_url, response, store, duration_ms, secrets
                    )
                except Exception as exc:
                    duration_ms = (time.perf_counter() - t_step) * 1000.0
                    _, msg = classify_request_exception(exc, secrets + store.secret_values())
                    res = WorkflowStepResult(
                        step_index=idx,
                        step_name=step.name,
                        method=step.method,
                        url=redact_url(rendered_url),
                        status=StepStatus.FAILED,
                        expected_status=step.expected_status_codes,
                        duration_ms=round(duration_ms, 3),
                        error=msg,
                    )

                step_results.append(res)
                if res.status == StepStatus.FAILED and _should_stop_after_failure(workflow, step):
                    aborted = True
        finally:
            await client.aclose()

        completed_at = datetime.now(timezone.utc)
        total_ms = round((time.perf_counter() - t_total) * 1000.0, 3)
        return _build_workflow_report(
            workflow, step_results, store, total_ms, started_at, completed_at
        )


def _build_workflow_report(
    workflow: WorkflowDefinition,
    step_results: list[WorkflowStepResult],
    store: VariableStore,
    total_ms: float,
    started_at: datetime,
    completed_at: datetime,
) -> WorkflowReport:
    passed = sum(1 for s in step_results if s.status == StepStatus.PASSED)
    failed = sum(1 for s in step_results if s.status == StepStatus.FAILED)
    skipped = sum(1 for s in step_results if s.status == StepStatus.SKIPPED)
    return WorkflowReport(
        workflow_name=workflow.name,
        success=failed == 0,
        total_steps=len(step_results),
        passed_steps=passed,
        failed_steps=failed,
        skipped_steps=skipped,
        total_duration_ms=total_ms,
        steps=step_results,
        variables=store.as_dict(redact_secrets=True),
        started_at=started_at,
        completed_at=completed_at,
    )

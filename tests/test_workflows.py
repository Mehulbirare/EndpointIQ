"""Tests for multi-step API workflow engine, variable extraction, YAML loading, and auth."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from endpointiq import (
    AuthConfig,
    AuthType,
    EndpointIQ,
    HttpMethod,
    SecurityConfig,
    StepStatus,
    WorkflowBuilder,
    WorkflowDefinition,
)
from endpointiq.security import REDACTED


def test_python_builder_login_profile_orders_workflow() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/auth/login":
            body = json.loads(request.content.decode("utf-8"))
            if body.get("username") == "alice":
                return httpx.Response(
                    200,
                    json={"access_token": "jwt-super-secret-token", "user": {"id": 101}},
                    headers={"X-Session-Id": "sess-999"},
                )
            return httpx.Response(401)
        if request.url.path == "/users/101":
            if request.headers.get("Authorization") != "Bearer jwt-super-secret-token":
                return httpx.Response(403)
            return httpx.Response(
                200,
                json={"id": 101, "name": "Alice", "email": "alice@example.com", "status": "active"},
            )
        if request.url.path == "/users/101/orders":
            if request.headers.get("X-Session-Id") != "sess-999":
                return httpx.Response(403)
            return httpx.Response(
                200,
                json={"orders": [{"order_id": "ord-1", "total": 49.99}]},
            )
        return httpx.Response(404)

    wf = (
        WorkflowBuilder("Auth to Orders E2E", variables={"username": "alice"})
        .add_step(
            "Login",
            "https://api.example.com/auth/login",
            method=HttpMethod.POST,
            json={"username": "{{username}}", "password": "pw"},
            extract={
                "auth_token": "$.access_token",
                "user_id": "user.id",
                "session_id": "header.X-Session-Id",
            },
            required_fields=["access_token", "user.id"],
        )
        .add_step(
            "Fetch Profile",
            "https://api.example.com/users/{{user_id}}",
            headers={"Authorization": "Bearer {{auth_token}}"},
            required_fields=["id", "name", "email"],
            expected_values={"id": "{{user_id}}", "status": "active"},
        )
        .add_step(
            "Fetch Orders",
            "https://api.example.com/users/{{user_id}}/orders",
            headers={
                "Authorization": "Bearer {{auth_token}}",
                "X-Session-Id": "{{session_id}}",
            },
            required_fields=["orders[0].order_id"],
            field_types={"orders[0].total": "float"},
        )
        .build()
    )

    with EndpointIQ(sync_transport=httpx.MockTransport(handler)) as iq:
        report = iq.run_workflow(wf)

    assert report.success is True
    assert report.total_steps == 3
    assert report.passed_steps == 3
    assert report.failed_steps == 0
    assert report.skipped_steps == 0

    # Secret variables (auth_token) must be redacted in report outputs
    assert report.steps[0].extracted_variables["auth_token"] == REDACTED
    assert report.steps[0].extracted_variables["user_id"] == 101
    assert report.variables["auth_token"] == REDACTED
    assert "jwt-super-secret-token" not in report.model_dump_json()


def test_workflow_stop_on_failure_and_continue_on_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/step1":
            return httpx.Response(500, json={"error": "boom"})
        return httpx.Response(200, json={"ok": True})

    wf_stop = (
        WorkflowBuilder("Stop Early", stop_on_failure=True)
        .add_step("Fail Step", "https://api.example.com/step1", expected_status=200)
        .add_step("Should Skip", "https://api.example.com/step2", expected_status=200)
        .build()
    )
    with EndpointIQ(sync_transport=httpx.MockTransport(handler)) as iq:
        rep_stop = iq.run_workflow(wf_stop)

    assert rep_stop.success is False
    assert rep_stop.failed_steps == 1
    assert rep_stop.skipped_steps == 1
    assert rep_stop.steps[1].status == StepStatus.SKIPPED

    wf_continue = (
        WorkflowBuilder("Continue On Failure", stop_on_failure=True)
        .add_step(
            "Fail But Continue",
            "https://api.example.com/step1",
            expected_status=200,
            continue_on_failure=True,
        )
        .add_step("Still Runs", "https://api.example.com/step2", expected_status=200)
        .build()
    )
    with EndpointIQ(sync_transport=httpx.MockTransport(handler)) as iq:
        rep_cont = iq.run_workflow(wf_continue)

    assert rep_cont.success is False
    assert rep_cont.failed_steps == 1
    assert rep_cont.passed_steps == 1
    assert rep_cont.skipped_steps == 0


@pytest.mark.asyncio
async def test_yaml_workflow_and_async_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("WORKFLOW_API_SECRET", "env-api-key-777")
    wf_file = tmp_path / "workflow.yaml"
    wf_file.write_text(
        """
name: YAML Async Workflow
variables:
  org: acme
steps:
  - name: Create Token
    url: https://api.example.com/orgs/{{org}}/token
    method: POST
    expected_status: 201
    headers:
      X-Bootstrap-Key: "${WORKFLOW_API_SECRET}"
    extract:
      api_token: token
  - name: Verify Resource
    url: https://api.example.com/orgs/{{org}}/info
    headers:
      Authorization: "Bearer {{api_token}}"
    required_fields:
      - org
    expected_values:
      org: "{{org}}"
""",
        encoding="utf-8",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/orgs/acme/token":
            assert request.headers.get("X-Bootstrap-Key") == "env-api-key-777"
            return httpx.Response(201, json={"token": "tok-abc"})
        if request.url.path == "/orgs/acme/info":
            assert request.headers.get("Authorization") == "Bearer tok-abc"
            return httpx.Response(200, json={"org": "acme"})
        return httpx.Response(404)

    definition = WorkflowDefinition.from_yaml(wf_file)
    async with EndpointIQ(
        async_transport=httpx.MockTransport(handler),
        security=SecurityConfig(),
    ) as iq:
        report = await iq.arun_workflow(definition)

    assert report.success is True
    assert report.passed_steps == 2
    assert report.variables["api_token"] == REDACTED


def test_all_auth_strategies_and_query_redaction() -> None:
    observed_auth: list[tuple[str | None, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        observed_auth.append((request.headers.get("Authorization"), str(request.url)))
        return httpx.Response(200, json={"ok": True})

    with EndpointIQ(sync_transport=httpx.MockTransport(handler)) as iq:
        iq.add_endpoint(
            name="Basic",
            url="https://api.example.com/basic",
            auth=AuthConfig(type=AuthType.BASIC, username="u1", password="p1"),
        )
        iq.add_endpoint(
            name="QueryKey",
            url="https://api.example.com/q",
            auth=AuthConfig(
                type=AuthType.API_KEY,
                api_key="secret-q-key",
                query_param="api_key",
            ),
        )
        iq.add_endpoint(
            name="Custom",
            url="https://api.example.com/custom",
            auth=AuthConfig(type=AuthType.CUSTOM, custom_headers={"X-Custom-Auth": "c-val"}),
        )
        results = iq.check_all(concurrency=1)

    assert all(r.is_healthy for r in results)
    assert observed_auth[0][0] is not None and observed_auth[0][0].startswith("Basic ")
    assert "api_key=secret-q-key" in observed_auth[1][1]
    assert "secret-q-key" not in results[1].url

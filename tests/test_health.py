"""Tests for HealthChecker and EndpointIQ public API (sync, async, retries, local mock)."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from endpointiq import EndpointIQ, ErrorCategory, HealthStatus, HttpMethod


class _DemoMockHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/api/users":
            payload = json.dumps({"users": [{"id": 1, "name": "Alice"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Server-Timing", "app;dur=3.1")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif self.path == "/api/slow":
            time.sleep(0.06)
            payload = b'{"status":"slow"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            payload = b'{"error":"service unavailable"}'
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture()
def mock_http_server() -> str:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DemoMockHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


def test_endpointiq_live_mock_server_checks(mock_http_server: str) -> None:
    with EndpointIQ(allow_private_networks=True, slow_threshold_ms=30.0) as client:
        client.add_endpoint(
            name="Users API",
            url=f"{mock_http_server}/api/users",
            method="GET",
            expected_status=200,
        )
        client.add_endpoint(
            name="Slow API",
            url=f"{mock_http_server}/api/slow",
            method="GET",
            expected_status=200,
        )
        client.add_endpoint(
            name="Broken API",
            url=f"{mock_http_server}/api/down",
            method="GET",
            expected_status=200,
        )

        results = client.check_all()

    assert [r.name for r in results] == ["Users API", "Slow API", "Broken API"]

    users, slow, broken = results
    assert users.status == HealthStatus.HEALTHY
    assert users.status_code == 200
    assert users.response_time > 0
    assert users.timing.server_reported_ms == 3.1
    assert users.is_healthy is True

    assert slow.status == HealthStatus.DEGRADED
    assert slow.is_slow is True
    assert slow.is_up is True
    assert slow.is_healthy is False

    assert broken.status == HealthStatus.UNHEALTHY
    assert broken.status_code == 503
    assert broken.error_type == ErrorCategory.HTTP_ERROR
    assert broken.is_up is False


def test_retry_policy_idempotent_vs_non_idempotent() -> None:
    calls = {"get": 0, "post": 0, "post_opt_in": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/flaky-get":
            calls["get"] += 1
            if calls["get"] < 3:
                return httpx.Response(503)
            return httpx.Response(200)
        if request.url.path == "/flaky-post":
            calls["post"] += 1
            return httpx.Response(503)
        if request.url.path == "/flaky-post-retry":
            calls["post_opt_in"] += 1
            if calls["post_opt_in"] < 2:
                return httpx.Response(503)
            return httpx.Response(201)
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    with EndpointIQ(retries=2, sync_transport=transport) as iq:
        iq.config.monitoring.retry_delay = 0.0
        iq.add_endpoint(name="Flaky GET", url="https://api.example.com/flaky-get")
        iq.add_endpoint(
            name="Flaky POST Default",
            url="https://api.example.com/flaky-post",
            method=HttpMethod.POST,
        )
        iq.add_endpoint(
            name="Flaky POST Opt-In",
            url="https://api.example.com/flaky-post-retry",
            method=HttpMethod.POST,
            expected_status=201,
            retry_non_idempotent=True,
        )
        results = iq.check_all(concurrency=1)

    assert calls["get"] == 3
    assert results[0].status == HealthStatus.HEALTHY
    assert results[0].attempts == 3

    # Non-idempotent POST must NOT retry automatically even when global retries=2
    assert calls["post"] == 1
    assert results[1].status == HealthStatus.UNHEALTHY
    assert results[1].attempts == 1

    # Explicitly opted-in POST may retry
    assert calls["post_opt_in"] == 2
    assert results[2].status == HealthStatus.HEALTHY
    assert results[2].attempts == 2


@pytest.mark.asyncio
async def test_async_check_all_and_error_handling() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/timeout":
            raise httpx.ReadTimeout("read timed out", request=request)
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    async with EndpointIQ(async_transport=transport) as iq:
        iq.add_endpoint(name="OK", url="https://api.example.com/ok")
        iq.add_endpoint(name="Timeout", url="https://api.example.com/timeout")
        iq.add_endpoint(name="Disabled", url="https://api.example.com/skip", enabled=False)

        results = await iq.acheck_all()

    assert len(results) == 2
    assert results[0].is_healthy is True
    assert results[1].status == HealthStatus.UNHEALTHY
    assert results[1].error_type == ErrorCategory.TIMEOUT


def test_from_yaml_loading(tmp_path: Path) -> None:
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        """
project:
  name: TestSuite
monitoring:
  timeout: 5
  retries: 1
performance:
  slow_threshold_ms: 500
endpoints:
  - name: Users API
    url: https://api.example.com/users
    method: GET
    expected_status: 200
    enabled: true
""",
        encoding="utf-8",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[])

    iq = EndpointIQ.from_yaml(cfg_file, sync_transport=httpx.MockTransport(handler))
    with iq:
        assert iq.config.project.name == "TestSuite"
        res = iq.check_endpoint("Users API")
        assert res.is_healthy is True

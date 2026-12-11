"""Tests for HTTP clients, authentication resolution, SSRF security, and error taxonomy."""

from __future__ import annotations

import socket
import ssl

import httpx
import pytest

from endpointiq.config import AuthConfig, AuthType, EndpointConfig, SecurityConfig
from endpointiq.core.client import (
    AsyncHttpClient,
    SyncHttpClient,
    classify_request_exception,
    parse_server_timing_ms,
)
from endpointiq.exceptions import ConfigurationError, DNSResolutionError, SecurityError
from endpointiq.models import ErrorCategory, HttpMethod
from endpointiq.security import redact_headers, redact_text, redact_url, validate_url


def test_security_redaction_utilities() -> None:
    headers = {
        "Authorization": "Bearer super-secret-token",
        "X-API-Key": "my-secret-key",
        "Content-Type": "application/json",
    }
    redacted = redact_headers(headers)
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["X-API-Key"] == "[REDACTED]"
    assert redacted["Content-Type"] == "application/json"

    masked_url = redact_url("https://alice:pw123@api.example.com/v1?api_key=xyz&page=2")
    assert "alice" not in masked_url
    assert "pw123" not in masked_url
    assert "xyz" not in masked_url
    assert "page=2" in masked_url

    masked_text = redact_text(
        "Failed with Authorization Bearer abc123def and secret my_secret_val",
        secrets=["my_secret_val"],
    )
    assert "abc123def" not in masked_text
    assert "my_secret_val" not in masked_text


@pytest.mark.parametrize(
    "blocked_url",
    [
        "file:///etc/passwd",
        "ftp://example.com/resource",
        "http://127.0.0.1:8080/health",
        "http://10.0.0.5/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8000/status",
        "http://[::ffff:127.0.0.1]/admin",
        "http://localhost:8000/api",
        "http://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@api.example.com/users",
    ],
)
def test_validate_url_blocks_unsafe_targets(blocked_url: str) -> None:
    with pytest.raises(SecurityError):
        validate_url(blocked_url, resolve_dns=False)


def test_validate_url_allows_authorized_private_network() -> None:
    url = validate_url(
        "http://127.0.0.1:8080/health",
        allow_private_networks=True,
        resolve_dns=False,
    )
    assert url == "http://127.0.0.1:8080/health"

    allowed = validate_url(
        "http://localhost:9000/health",
        allow_private_networks=False,
        allowed_hosts=["localhost"],
        resolve_dns=False,
    )
    assert allowed == "http://localhost:9000/health"


def test_validate_url_blocks_dns_resolving_to_private_ip() -> None:
    def fake_resolver(host: str, port: int) -> list[str]:
        return ["10.20.30.40"]

    with pytest.raises(SecurityError):
        validate_url(
            "https://rebind.example.com/api",
            allow_private_networks=False,
            resolve_dns=True,
            resolver=fake_resolver,
        )


def test_validate_url_raises_dns_error_on_gaierror() -> None:
    def failing_resolver(host: str, port: int) -> list[str]:
        raise socket.gaierror("Name or service not known")

    with pytest.raises(DNSResolutionError):
        validate_url(
            "https://nonexistent.example.com/api",
            resolve_dns=True,
            resolver=failing_resolver,
        )


def test_parse_server_timing_ms() -> None:
    assert parse_server_timing_ms({"Server-Timing": "db;dur=12.5, total;dur=30.2"}) == 30.2
    assert parse_server_timing_ms({"Server-Timing": "db;dur=10, app;dur=15.5"}) == 25.5
    assert parse_server_timing_ms({"X-Response-Time": "42.5ms"}) == 42.5
    assert parse_server_timing_ms({"X-Response-Time": "0.15s"}) == 150.0
    assert parse_server_timing_ms({"Content-Type": "application/json"}) is None


def test_auth_config_env_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EIQ_TEST_TOKEN", "secret-jwt-999")
    auth = AuthConfig(type=AuthType.BEARER, token_env="EIQ_TEST_TOKEN")
    resolved = auth.resolve()
    assert resolved.headers["Authorization"] == "Bearer secret-jwt-999"
    assert "secret-jwt-999" in resolved.secrets
    assert "secret-jwt-999" not in repr(auth)

    missing = AuthConfig(type=AuthType.BEARER, token_env="DEFINITELY_UNSET_VAR_XYZ")
    with pytest.raises(ConfigurationError):
        missing.resolve()


def test_sync_client_methods_auth_and_cross_origin_redirect_stripping() -> None:
    seen_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        if request.url.host == "api.example.com" and request.url.path == "/redirect":
            return httpx.Response(
                302,
                headers={"Location": "https://cdn.other.com/final"},
            )
        if request.url.host == "api.example.com" and request.url.path == "/ssrf-redirect":
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        return httpx.Response(
            200,
            json={"ok": True, "method": request.method},
            headers={"Server-Timing": "app;dur=4.2", "Set-Cookie": "sid=secret"},
        )

    transport = httpx.MockTransport(handler)
    client = SyncHttpClient(transport=transport)
    try:
        ep = EndpointConfig(
            name="Cross Origin Redirect",
            url="https://api.example.com/redirect",
            method=HttpMethod.POST,
            json={"hello": "world"},
            auth=AuthConfig(type=AuthType.BEARER, token="top-secret"),
        )
        resp, secrets = client.send(ep)
        assert resp.status_code == 200
        assert resp.redirect_count == 1
        assert resp.server_reported_ms == 4.2
        lowered_headers = {k.lower(): v for k, v in resp.headers.items()}
        assert lowered_headers["set-cookie"] == "[REDACTED]"
        assert "top-secret" in secrets

        # Initial request has Authorization; cross-origin hop must strip it and switch POST -> GET
        assert seen_requests[0].headers["Authorization"] == "Bearer top-secret"
        assert "authorization" not in {k.lower() for k in seen_requests[1].headers}
        assert seen_requests[1].method == "GET"

        # Redirect to metadata IP must raise SecurityError
        ssrf_ep = EndpointConfig(
            name="SSRF Redirect",
            url="https://api.example.com/ssrf-redirect",
        )
        with pytest.raises(SecurityError):
            client.send(ssrf_ep)
    finally:
        client.close()


@pytest.mark.asyncio
async def test_async_client_send_and_headers() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            201,
            json={"created": True},
            headers={"X-Response-Time": "9.5ms"},
        )

    transport = httpx.MockTransport(handler)
    client = AsyncHttpClient(
        transport=transport,
        security=SecurityConfig(allow_private_networks=False),
    )
    try:
        ep = EndpointConfig(
            name="Create Item",
            url="https://api.example.com/items",
            method=HttpMethod.POST,
            expected_status=201,
            params={"dry_run": "true"},
            data={"field": "value"},
            auth=AuthConfig(type=AuthType.API_KEY, api_key="k123", header_name="X-API-Key"),
        )
        resp, _ = await client.send(ep)
        assert resp.status_code == 201
        assert resp.server_reported_ms == 9.5
    finally:
        await client.aclose()


def test_exception_classification() -> None:
    ssl_exc = httpx.ConnectError("TLS fail", request=httpx.Request("GET", "https://a.com"))
    ssl_exc.__cause__ = ssl.SSLCertVerificationError("certificate verify failed")
    cat, _ = classify_request_exception(ssl_exc)
    assert cat == ErrorCategory.SSL_ERROR

    dns_exc = httpx.ConnectError("DNS fail", request=httpx.Request("GET", "https://a.com"))
    dns_exc.__cause__ = socket.gaierror(11001, "getaddrinfo failed")
    cat, _ = classify_request_exception(dns_exc)
    assert cat == ErrorCategory.DNS_ERROR

    timeout_exc = httpx.ReadTimeout("timed out", request=httpx.Request("GET", "https://a.com"))
    cat, _ = classify_request_exception(timeout_exc)
    assert cat == ErrorCategory.TIMEOUT

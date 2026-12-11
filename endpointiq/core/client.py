"""Synchronous and asynchronous HTTPX clients with SSRF and redirect security controls."""

from __future__ import annotations

import re
import socket
import ssl
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import httpx

from endpointiq.config import EndpointConfig, SecurityConfig
from endpointiq.exceptions import (
    ConfigurationError,
    DNSResolutionError,
    RequestError,
    SecurityError,
)
from endpointiq.models import ErrorCategory
from endpointiq.security import (
    is_cross_origin,
    is_sensitive_key,
    redact_headers,
    redact_text,
    redact_url,
    validate_url,
)

_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_SERVER_TIMING_DUR_RE = re.compile(
    r"(?:^|,)\s*([^;,\s]+)\s*[^,]*;\s*dur\s*=\s*([0-9]+(?:\.[0-9]+)?)"
)
_X_RESPONSE_TIME_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*(ms|s)?\s*$", re.IGNORECASE)


@dataclass
class HttpResponseData:
    """Normalized HTTP response wrapper produced by sync and async clients."""

    status_code: int
    headers: dict[str, str]
    body: bytes
    text: str
    request_duration_ms: float
    server_reported_ms: float | None
    redirect_count: int
    final_url: str
    raw_headers: dict[str, str] = field(default_factory=dict, repr=False)


def parse_server_timing_ms(headers: Mapping[str, str]) -> float | None:
    """Extract server-reported duration in milliseconds from response headers if available."""
    lowered = {k.lower(): v for k, v in headers.items()}

    server_timing = lowered.get("server-timing")
    if server_timing:
        matches = _SERVER_TIMING_DUR_RE.findall(server_timing)
        if matches:
            for metric_name, dur_str in matches:
                if metric_name.lower() == "total":
                    return float(dur_str)
            return sum(float(dur_str) for _, dur_str in matches)

    x_resp_time = lowered.get("x-response-time")
    if x_resp_time:
        match = _X_RESPONSE_TIME_RE.match(x_resp_time)
        if match:
            value = float(match.group(1))
            unit = (match.group(2) or "ms").lower()
            return value * 1000.0 if unit == "s" else value

    return None


def _iter_exception_chain(exc: BaseException) -> list[BaseException]:
    chain: list[BaseException] = []
    visited: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in visited:
        visited.add(id(current))
        chain.append(current)
        current = current.__cause__ or current.__context__
    return chain


def classify_request_exception(
    exc: Exception,
    secrets: Sequence[str] = (),
) -> tuple[ErrorCategory, str]:
    """Map low-level network/TLS/security exceptions to a normalized ErrorCategory."""
    chain = _iter_exception_chain(exc)
    raw_message = redact_text(str(exc), secrets)

    for node in chain:
        if isinstance(node, SecurityError):
            return ErrorCategory.SECURITY_ERROR, redact_text(str(node), secrets)
        if isinstance(node, (DNSResolutionError, socket.gaierror)):
            return ErrorCategory.DNS_ERROR, redact_text(str(node), secrets)
        if isinstance(node, ssl.SSLError):
            return ErrorCategory.SSL_ERROR, redact_text(str(node), secrets)
        if isinstance(node, httpx.TimeoutException):
            return ErrorCategory.TIMEOUT, redact_text(str(node), secrets)

    lowered = raw_message.lower()
    if "ssl" in lowered or "certificate" in lowered or "tls" in lowered:
        return ErrorCategory.SSL_ERROR, raw_message
    if "getaddrinfo" in lowered or "name or service not known" in lowered or "nodename" in lowered:
        return ErrorCategory.DNS_ERROR, raw_message
    if isinstance(exc, (httpx.ConnectError, httpx.NetworkError, httpx.RemoteProtocolError)):
        return ErrorCategory.CONNECTION_ERROR, raw_message
    if isinstance(exc, RequestError):
        return ErrorCategory.CONNECTION_ERROR, raw_message
    if isinstance(exc, httpx.HTTPError):
        return ErrorCategory.CONNECTION_ERROR, raw_message
    return ErrorCategory.UNKNOWN, raw_message


def _prepare_request_inputs(
    endpoint: EndpointConfig,
    security: SecurityConfig,
) -> tuple[dict[str, str], dict[str, Any], list[str], bool, bool]:
    headers = dict(endpoint.headers)
    params = dict(endpoint.params)
    secrets: list[str] = []

    if endpoint.auth is not None:
        resolved_auth = endpoint.auth.resolve()
        headers.update(resolved_auth.headers)
        params.update(resolved_auth.query_params)
        secrets.extend(resolved_auth.secrets)

    allow_private = (
        endpoint.allow_private_networks
        if endpoint.allow_private_networks is not None
        else security.allow_private_networks
    )
    verify_ssl = endpoint.verify_ssl if endpoint.verify_ssl is not None else security.verify_ssl
    return headers, params, secrets, allow_private, verify_ssl


def _strip_sensitive_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if not is_sensitive_key(k)}


def _build_next_hop(
    response: httpx.Response,
    current_url: str,
    current_method: str,
    current_headers: dict[str, str],
    current_json: Any,
    current_data: dict[str, Any] | None,
    *,
    allow_private: bool,
    security: SecurityConfig,
    resolve_dns: bool,
    dns_resolver: Callable[[str, int], list[str]] | None,
) -> tuple[str, str, dict[str, str], dict[str, Any] | None, Any, dict[str, Any] | None]:
    location = response.headers.get("location")
    if not location:
        raise RequestError("Redirect response is missing a 'Location' header.")

    next_url = urljoin(current_url, location)
    validate_url(
        next_url,
        allow_private_networks=allow_private,
        allowed_hosts=security.allowed_hosts,
        allow_url_credentials=security.allow_url_credentials,
        resolve_dns=resolve_dns,
        resolver=dns_resolver,
    )

    next_headers = dict(current_headers)
    if is_cross_origin(current_url, next_url):
        next_headers = _strip_sensitive_headers(next_headers)

    next_method = current_method
    next_json = current_json
    next_data = current_data
    if response.status_code == 303 or (
        response.status_code in (301, 302) and current_method not in ("GET", "HEAD")
    ):
        next_method = "GET"
        next_json = None
        next_data = None

    return next_url, next_method, next_headers, None, next_json, next_data


def _finalize_response(
    response: httpx.Response,
    wire_duration_ms: float,
    redirect_count: int,
    final_url: str,
) -> HttpResponseData:
    raw_headers = dict(response.headers.items())
    server_ms = parse_server_timing_ms(raw_headers)
    return HttpResponseData(
        status_code=response.status_code,
        headers=redact_headers(raw_headers),
        body=response.content,
        text=response.text,
        request_duration_ms=wire_duration_ms,
        server_reported_ms=server_ms,
        redirect_count=redirect_count,
        final_url=redact_url(final_url),
        raw_headers=raw_headers,
    )


class SyncHttpClient:
    """Synchronous HTTPX client wrapper with pooled connections and SSRF-safe redirects."""

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        max_connections: int = 20,
        security: SecurityConfig | None = None,
        transport: httpx.BaseTransport | None = None,
        dns_resolver: Callable[[str, int], list[str]] | None = None,
    ) -> None:
        self._timeout = timeout
        self._security = security or SecurityConfig()
        self._transport = transport
        self._dns_resolver = dns_resolver
        self._limits = httpx.Limits(
            max_connections=max_connections,
            max_keepalive_connections=max(5, max_connections // 2),
        )
        self._clients: dict[bool, httpx.Client] = {}

    def _get_client(self, verify_ssl: bool) -> httpx.Client:
        client = self._clients.get(verify_ssl)
        if client is None or client.is_closed:
            kwargs: dict[str, Any] = {
                "verify": verify_ssl,
                "follow_redirects": False,
                "limits": self._limits,
                "timeout": httpx.Timeout(self._timeout),
            }
            if self._transport is not None:
                kwargs["transport"] = self._transport
            client = httpx.Client(**kwargs)
            self._clients[verify_ssl] = client
        return client

    def send(
        self,
        endpoint: EndpointConfig,
        *,
        timeout_override: float | None = None,
    ) -> tuple[HttpResponseData, list[str]]:
        """Execute a synchronous HTTP request with redirect & security enforcement."""
        headers, params, secrets, allow_private, verify_ssl = _prepare_request_inputs(
            endpoint, self._security
        )
        should_resolve_dns = self._transport is None or self._dns_resolver is not None

        current_url = validate_url(
            endpoint.url,
            allow_private_networks=allow_private,
            allowed_hosts=self._security.allowed_hosts,
            allow_url_credentials=self._security.allow_url_credentials,
            resolve_dns=should_resolve_dns,
            resolver=self._dns_resolver,
        )
        current_method = endpoint.method.value
        current_headers = headers
        current_params: dict[str, Any] | None = params or None
        current_json = endpoint.json_body
        current_data = endpoint.data
        effective_timeout = timeout_override or endpoint.timeout or self._timeout

        if current_json is not None and current_data is not None:
            raise ConfigurationError(
                f"Endpoint '{endpoint.name}' cannot specify both 'json' and 'data' bodies."
            )

        client = self._get_client(verify_ssl)
        redirect_count = 0
        wire_ms = 0.0

        while True:
            t0 = time.perf_counter()
            response = client.request(
                method=current_method,
                url=current_url,
                headers=current_headers,
                params=current_params,
                json=current_json,
                data=current_data,
                timeout=httpx.Timeout(effective_timeout),
            )
            wire_ms += (time.perf_counter() - t0) * 1000.0

            if (
                response.status_code in _REDIRECT_STATUS_CODES
                and endpoint.follow_redirects
                and "location" in response.headers
            ):
                if redirect_count >= endpoint.max_redirects:
                    raise RequestError(
                        f"Exceeded maximum redirect limit ({endpoint.max_redirects})."
                    )
                redirect_count += 1
                (
                    current_url,
                    current_method,
                    current_headers,
                    current_params,
                    current_json,
                    current_data,
                ) = _build_next_hop(
                    response,
                    current_url,
                    current_method,
                    current_headers,
                    current_json,
                    current_data,
                    allow_private=allow_private,
                    security=self._security,
                    resolve_dns=should_resolve_dns,
                    dns_resolver=self._dns_resolver,
                )
                continue

            return _finalize_response(response, wire_ms, redirect_count, current_url), secrets

    def close(self) -> None:
        """Close all pooled HTTPX clients."""
        for client in self._clients.values():
            if not client.is_closed:
                client.close()
        self._clients.clear()


class AsyncHttpClient:
    """Asynchronous HTTPX client wrapper with pooled connections and SSRF-safe redirects."""

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        max_connections: int = 20,
        security: SecurityConfig | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        dns_resolver: Callable[[str, int], list[str]] | None = None,
    ) -> None:
        self._timeout = timeout
        self._security = security or SecurityConfig()
        self._transport = transport
        self._dns_resolver = dns_resolver
        self._limits = httpx.Limits(
            max_connections=max_connections,
            max_keepalive_connections=max(5, max_connections // 2),
        )
        self._clients: dict[bool, httpx.AsyncClient] = {}

    def _get_client(self, verify_ssl: bool) -> httpx.AsyncClient:
        client = self._clients.get(verify_ssl)
        if client is None or client.is_closed:
            kwargs: dict[str, Any] = {
                "verify": verify_ssl,
                "follow_redirects": False,
                "limits": self._limits,
                "timeout": httpx.Timeout(self._timeout),
            }
            if self._transport is not None:
                kwargs["transport"] = self._transport
            client = httpx.AsyncClient(**kwargs)
            self._clients[verify_ssl] = client
        return client

    async def send(
        self,
        endpoint: EndpointConfig,
        *,
        timeout_override: float | None = None,
    ) -> tuple[HttpResponseData, list[str]]:
        """Execute an asynchronous HTTP request with redirect & security enforcement."""
        headers, params, secrets, allow_private, verify_ssl = _prepare_request_inputs(
            endpoint, self._security
        )
        should_resolve_dns = self._transport is None or self._dns_resolver is not None

        current_url = validate_url(
            endpoint.url,
            allow_private_networks=allow_private,
            allowed_hosts=self._security.allowed_hosts,
            allow_url_credentials=self._security.allow_url_credentials,
            resolve_dns=should_resolve_dns,
            resolver=self._dns_resolver,
        )
        current_method = endpoint.method.value
        current_headers = headers
        current_params: dict[str, Any] | None = params or None
        current_json = endpoint.json_body
        current_data = endpoint.data
        effective_timeout = timeout_override or endpoint.timeout or self._timeout

        if current_json is not None and current_data is not None:
            raise ConfigurationError(
                f"Endpoint '{endpoint.name}' cannot specify both 'json' and 'data' bodies."
            )

        client = self._get_client(verify_ssl)
        redirect_count = 0
        wire_ms = 0.0

        while True:
            t0 = time.perf_counter()
            response = await client.request(
                method=current_method,
                url=current_url,
                headers=current_headers,
                params=current_params,
                json=current_json,
                data=current_data,
                timeout=httpx.Timeout(effective_timeout),
            )
            wire_ms += (time.perf_counter() - t0) * 1000.0

            if (
                response.status_code in _REDIRECT_STATUS_CODES
                and endpoint.follow_redirects
                and "location" in response.headers
            ):
                if redirect_count >= endpoint.max_redirects:
                    raise RequestError(
                        f"Exceeded maximum redirect limit ({endpoint.max_redirects})."
                    )
                redirect_count += 1
                (
                    current_url,
                    current_method,
                    current_headers,
                    current_params,
                    current_json,
                    current_data,
                ) = _build_next_hop(
                    response,
                    current_url,
                    current_method,
                    current_headers,
                    current_json,
                    current_data,
                    allow_private=allow_private,
                    security=self._security,
                    resolve_dns=should_resolve_dns,
                    dns_resolver=self._dns_resolver,
                )
                continue

            return _finalize_response(response, wire_ms, redirect_count, current_url), secrets

    async def aclose(self) -> None:
        """Close all pooled asynchronous HTTPX clients."""
        for client in self._clients.values():
            if not client.is_closed:
                await client.aclose()
        self._clients.clear()

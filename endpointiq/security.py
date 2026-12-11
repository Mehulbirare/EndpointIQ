"""Security utilities: SSRF protection, URL validation, and secret redaction."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from collections.abc import Callable, Mapping, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from endpointiq.exceptions import ConfigurationError, DNSResolutionError, SecurityError

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "cookie",
        "set-cookie",
        "x-csrf-token",
    }
)

SENSITIVE_KEYWORDS: tuple[str, ...] = (
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "credential",
    "auth",
    "private_key",
)

BLOCKED_LOCAL_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
    }
)

BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
)

_ENV_BRACE_PATTERN = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")
_AUTH_TOKEN_PATTERN = re.compile(r"(?i)\b(bearer|basic|token)\s+([A-Za-z0-9\-._~+/]+=*)")

REDACTED = "[REDACTED]"


def is_sensitive_key(key: str) -> bool:
    """Return True if a header, query parameter, or variable name looks sensitive."""
    lowered = key.strip().lower()
    if lowered in SENSITIVE_HEADER_NAMES:
        return True
    return any(keyword in lowered for keyword in SENSITIVE_KEYWORDS)


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of HTTP headers with sensitive values masked."""
    sanitized: dict[str, str] = {}
    for key, value in headers.items():
        sanitized[key] = REDACTED if is_sensitive_key(key) else value
    return sanitized


def redact_url(url: str) -> str:
    """Mask embedded credentials and sensitive query parameters in a URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "[INVALID_URL]"

    netloc = parts.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"***:***@{host_part}"

    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        sanitized_pairs = [(k, REDACTED if is_sensitive_key(k) else v) for k, v in pairs]
        query = urlencode(sanitized_pairs)

    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def redact_text(text: str, secrets: Sequence[str] = ()) -> str:
    """Mask known secrets and common Authorization token patterns in arbitrary text."""
    if not text:
        return text
    sanitized = text
    for secret in secrets:
        if secret:
            sanitized = sanitized.replace(secret, REDACTED)
    sanitized = _AUTH_TOKEN_PATTERN.sub(r"\1 [REDACTED]", sanitized)
    return sanitized


def resolve_env_value(value: str | None) -> str | None:
    """Resolve `${ENV_VAR}` or `env:ENV_VAR` references using process environment."""
    if value is None:
        return None
    stripped = value.strip()
    match = _ENV_BRACE_PATTERN.match(stripped)
    if match:
        env_name = match.group(1)
        resolved = os.environ.get(env_name)
        if resolved is None:
            raise ConfigurationError(f"Referenced environment variable '{env_name}' is not set.")
        return resolved
    if stripped.startswith("env:") and len(stripped) > 4:
        env_name = stripped[4:].strip()
        resolved = os.environ.get(env_name)
        if resolved is None:
            raise ConfigurationError(f"Referenced environment variable '{env_name}' is not set.")
        return resolved
    return value


def is_private_or_reserved_ip(ip_str: str) -> bool:
    """Check whether an IP string belongs to a private, loopback, link-local, or reserved range."""
    cleaned = ip_str.split("%", 1)[0].strip("[]")
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    # Inspect IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) via underlying IPv4 address.
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def _is_ip_literal(hostname: str) -> bool:
    cleaned = hostname.split("%", 1)[0].strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def is_blocked_local_hostname(hostname: str) -> bool:
    """Return True if hostname explicitly targets loopback, mDNS, or internal metadata domains."""
    lowered = hostname.rstrip(".").lower()
    if lowered in BLOCKED_LOCAL_HOSTNAMES:
        return True
    return any(lowered.endswith(suffix) for suffix in BLOCKED_HOST_SUFFIXES)


def _default_dns_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            addresses.append(str(sockaddr[0]))
    return addresses


def validate_url(
    url: str,
    *,
    allow_private_networks: bool = False,
    allowed_hosts: Sequence[str] = (),
    allow_url_credentials: bool = False,
    resolve_dns: bool = True,
    resolver: Callable[[str, int], list[str]] | None = None,
) -> str:
    """Validate URL syntax, scheme, embedded credentials, and SSRF/private network policies."""
    if not url or not isinstance(url, str):
        raise SecurityError("URL must be a non-empty string.")

    try:
        parts = urlsplit(url.strip())
    except ValueError as exc:
        raise SecurityError(f"Malformed URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SecurityError(
            f"Unsupported URL scheme '{parts.scheme}'. Only HTTP and HTTPS are allowed."
        )

    if not parts.hostname:
        raise SecurityError(f"URL '{redact_url(url)}' is missing a valid hostname.")

    try:
        port = parts.port
    except ValueError as exc:
        raise SecurityError(f"Invalid port in URL '{redact_url(url)}'.") from exc

    if not allow_url_credentials and (parts.username is not None or parts.password is not None):
        raise SecurityError("Embedded credentials in URLs are disallowed; use AuthConfig instead.")

    hostname = parts.hostname.lower()
    normalized_allowed = {h.strip().lower() for h in allowed_hosts if h.strip()}

    if not allow_private_networks and hostname not in normalized_allowed:
        if is_blocked_local_hostname(hostname):
            raise SecurityError(
                f"Access to internal/local hostname '{hostname}' is blocked by SSRF policy. "
                "Enable allow_private_networks or add the host to allowed_hosts to permit it."
            )

        if _is_ip_literal(hostname):
            if is_private_or_reserved_ip(hostname):
                raise SecurityError(
                    f"Access to private/reserved IP '{hostname}' is blocked by SSRF policy. "
                    "Enable allow_private_networks or add the host to allowed_hosts to permit it."
                )
        elif resolve_dns:
            effective_port = port or (443 if scheme == "https" else 80)
            dns_fn = resolver or _default_dns_resolver
            try:
                resolved_ips = dns_fn(hostname, effective_port)
            except socket.gaierror as exc:
                raise DNSResolutionError(
                    f"DNS resolution failed for host '{hostname}': {exc}"
                ) from exc

            for ip_addr in resolved_ips:
                if is_private_or_reserved_ip(ip_addr):
                    raise SecurityError(
                        f"Host '{hostname}' resolved to private/reserved IP '{ip_addr}', "
                        "which is blocked by SSRF policy."
                    )

    return url.strip()


def is_cross_origin(url_a: str, url_b: str) -> bool:
    """Return True if two URLs differ in scheme, hostname, or effective port."""
    a = urlsplit(url_a)
    b = urlsplit(url_b)

    def _effective_port(parts: object) -> int | None:
        scheme = getattr(parts, "scheme", "").lower()
        port = getattr(parts, "port", None)
        if port is not None:
            return int(port)
        if scheme == "https":
            return 443
        if scheme == "http":
            return 80
        return None

    host_a = (a.hostname or "").lower()
    host_b = (b.hostname or "").lower()
    return (
        a.scheme.lower() != b.scheme.lower()
        or host_a != host_b
        or _effective_port(a) != _effective_port(b)
    )

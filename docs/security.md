# EndpointIQ Security Model

EndpointIQ treats monitored URLs, YAML configurations, and HTTP responses as potentially untrusted inputs.

## Key Security Controls

1. **TLS Verification Enabled by Default**:
   - `SecurityConfig.verify_ssl` defaults to `True`. Disabling TLS verification requires explicit opt-in (`verify_ssl=False` or CLI `--insecure`, which emits a stderr warning).
2. **SSRF & Internal Network Protection**:
   - Only `http://` and `https://` schemes are permitted.
   - `SecurityConfig.allow_private_networks` defaults to `False`.
   - Before every connection and every HTTP redirect hop, EndpointIQ validates the target hostname and resolved IP addresses against private, loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16` metadata IP), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), multicast, and reserved ranges, as well as local/internal hostnames (`localhost`, `*.local`, `*.internal`, `metadata.google.internal`).
   - Authorized internal endpoints must be explicitly permitted via `allow_private_networks=True`, `allowed_hosts=[...]`, or CLI `--allow-private`.
3. **Safe Redirect Handling**:
   - Automatic client redirect following is disabled; EndpointIQ executes a bounded hop-by-hop redirect loop (`max_redirects` default `5`), validating each redirect target URL against SSRF policy and stripping sensitive headers (`Authorization`, `Cookie`, `X-API-Key`, etc.) on cross-origin redirects.
4. **Secret Handling & Redaction**:
   - Credentials support environment-variable resolution (`token_env`, `password_env`, `api_key_env`, `${ENV_VAR}`, `env:ENV_VAR`) and are wrapped in `pydantic.SecretStr`.
   - Sensitive HTTP headers, URL userinfo, sensitive query parameters, and sensitive workflow variables (`token`, `secret`, `password`, `api_key`, etc.) are masked as `[REDACTED]` in check results, workflow reports, exceptions, and exports.
5. **Minimal History Persistence**:
   - SQLite history stores endpoint metadata, status codes, timing metrics, and sanitized error messages only. Request bodies, response payloads, and HTTP headers are not persisted.
6. **Non-Idempotent Retry Safety**:
   - `POST` and `PATCH` requests are not automatically retried unless `retry_non_idempotent=True` is explicitly configured.

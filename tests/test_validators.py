"""Tests for JSON, schema, custom, and CheckResult response validation."""

from __future__ import annotations

import httpx

from endpointiq import EndpointIQ, ErrorCategory, HealthStatus, ResponseValidator


def test_check_result_validate_json_success_and_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/valid":
            return httpx.Response(
                200,
                json={
                    "id": 42,
                    "name": "Alice",
                    "email": "alice@example.com",
                    "status": "active",
                    "meta": {"verified": True, "roles": ["admin"]},
                },
            )
        if request.url.path == "/invalid-fields":
            return httpx.Response(200, json={"id": True, "name": "Bob", "status": "inactive"})
        return httpx.Response(200, text="<html>not json</html>")

    transport = httpx.MockTransport(handler)
    with EndpointIQ(sync_transport=transport) as iq:
        iq.add_endpoint(name="Valid User", url="https://api.example.com/valid")
        iq.add_endpoint(name="Bad User", url="https://api.example.com/invalid-fields")
        iq.add_endpoint(name="Non JSON", url="https://api.example.com/html")
        results = iq.check_all(concurrency=1)

    valid_res = results[0].validate_json(
        required_fields=["id", "name", "email", "meta.roles[0]"],
        field_types={"id": int, "meta.verified": bool},
        expected_values={"status": "active", "meta.roles[0]": "admin"},
    )
    assert valid_res.is_valid is True
    assert bool(valid_res) is True
    assert valid_res.errors == []
    assert results[0].status == HealthStatus.HEALTHY

    bad_res = results[1].validate_json(
        required_fields=["id", "name", "email"],
        field_types={"id": "int"},
        expected_values={"status": "active"},
    )
    assert bad_res.is_valid is False
    # Ensures bool True is not accepted as int and missing email / wrong status are reported
    assert any("email" in err for err in bad_res.errors)
    assert any("expected type int" in err for err in bad_res.errors)
    assert any("status" in err for err in bad_res.errors)
    assert results[1].status == HealthStatus.UNHEALTHY
    assert results[1].error_type == ErrorCategory.VALIDATION_ERROR

    non_json = results[2].validate_json(required_fields=["id"])
    assert non_json.is_valid is False
    assert any("Invalid JSON" in err for err in non_json.errors)


def test_json_schema_and_custom_validators() -> None:
    schema = {
        "type": "object",
        "required": ["id", "price"],
        "properties": {
            "id": {"type": "integer"},
            "price": {"type": "number", "minimum": 0},
        },
    }

    ok = ResponseValidator.validate_json(
        {"id": 10, "price": 19.5},
        schema=schema,
        custom_validators=[lambda d: d["price"] < 100 or "Price exceeds limit"],
    )
    assert ok.is_valid is True

    bad = ResponseValidator.validate_json(
        {"id": "ten", "price": -5},
        schema=schema,
        custom_validators=[lambda d: False],
    )
    assert bad.is_valid is False
    assert len(bad.errors) == 3


def test_declarative_endpoint_validation_in_health_check() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"service": "auth", "healthy": False})

    with EndpointIQ(sync_transport=httpx.MockTransport(handler)) as iq:
        iq.add_endpoint(
            name="Auth Service",
            url="https://api.example.com/health",
            required_fields=["service", "healthy"],
            field_types={"service": "str", "healthy": "bool"},
            expected_values={"healthy": True},
        )
        result = iq.check_endpoint("Auth Service")

    assert result.status == HealthStatus.UNHEALTHY
    assert result.error_type == ErrorCategory.VALIDATION_ERROR
    assert len(result.validation_errors) == 1
    assert "healthy" in result.validation_errors[0]

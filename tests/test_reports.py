"""Tests for JSON and CSV report generation."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import httpx
import pytest

from endpointiq import EndpointIQ, generate_csv_report, generate_json_report


def test_json_and_csv_report_generation(tmp_path: Path) -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/users":
            return httpx.Response(
                200,
                json={"ok": True},
                headers={"Server-Timing": "app;dur=5.2"},
            )
        calls["n"] += 1
        return httpx.Response(503)

    with EndpointIQ(sync_transport=httpx.MockTransport(handler)) as iq:
        iq.add_endpoint(
            name="Users API",
            url="https://api.example.com/users?token=hidden_secret",
        )
        iq.add_endpoint(name="=BadFormulaAPI", url="https://api.example.com/fail")
        results = iq.check_all(concurrency=1)

        json_out = tmp_path / "reports" / "report.json"
        csv_out = tmp_path / "reports" / "report.csv"
        json_str = iq.export_report(results, format="json", output_path=json_out)
        csv_str = iq.export_report(results, format="csv", output_path=csv_out)

        with pytest.raises(ValueError):
            iq.export_report(results, format="xml")

    assert json_out.exists()
    assert csv_out.exists()

    parsed = json.loads(json_str)
    assert parsed["summary"]["total_checks"] == 2
    assert parsed["summary"]["uptime_percentage"] == 50.0
    assert parsed["endpoints"]["Users API"]["request_duration"]["sample_count"] == 1
    assert parsed["results"][0]["server_reported_ms"] == 5.2
    assert "hidden_secret" not in json_str

    rows = list(csv.DictReader(io.StringIO(csv_str)))
    assert len(rows) == 2
    assert rows[0]["endpoint_name"] == "Users API"
    assert rows[0]["uptime_percentage"] == "100.0"
    # Formula prefix neutralized safely
    assert rows[1]["endpoint_name"] == "'=BadFormulaAPI"
    assert rows[1]["health_status"] == "unhealthy"


def test_direct_report_helpers() -> None:
    assert json.loads(generate_json_report([]))["summary"]["total_checks"] == 0
    assert "endpoint_name" in generate_csv_report([])

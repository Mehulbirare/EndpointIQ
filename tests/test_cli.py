"""Tests for all EndpointIQ CLI commands."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from typer.testing import CliRunner

from endpointiq.cli.main import app
from endpointiq.version import __version__

runner = CliRunner()


class _CliMockHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthy":
            body = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/profile":
            if self.headers.get("Authorization") != "Bearer tok-123":
                self.send_response(401)
                self.end_headers()
                return
            body = b'{"id":7,"name":"Alice"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b'{"status":"error"}')

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/login":
            body = b'{"token":"tok-123","user_id":7}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture()
def cli_mock_server() -> str:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CliMockHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


def test_cli_help_and_version() -> None:
    help_res = runner.invoke(app, ["--help"])
    assert help_res.exit_code == 0
    for cmd in ("check", "monitor", "report", "history", "workflow", "config", "version"):
        assert cmd in help_res.stdout

    ver_res = runner.invoke(app, ["version"])
    assert ver_res.exit_code == 0
    assert __version__ in ver_res.stdout


def test_cli_check_success_failure_and_export(cli_mock_server: str, tmp_path: Path) -> None:
    out_json = tmp_path / "check_report.json"
    ok_res = runner.invoke(
        app,
        [
            "check",
            f"{cli_mock_server}/healthy",
            "--allow-private",
            "--report-format",
            "json",
            "--output",
            str(out_json),
        ],
    )
    assert ok_res.exit_code == 0
    assert "HEALTHY" in ok_res.stdout
    assert out_json.exists()

    fail_res = runner.invoke(app, ["check", f"{cli_mock_server}/down", "--allow-private"])
    assert fail_res.exit_code == 1
    assert "UNHEALTHY" in fail_res.stdout


def test_cli_check_blocks_private_ip_by_default(cli_mock_server: str) -> None:
    blocked = runner.invoke(app, ["check", f"{cli_mock_server}/healthy"])
    assert blocked.exit_code == 1
    assert "SSRF" in blocked.stdout or "UNHEALTHY" in blocked.stdout


def test_cli_check_from_config_and_validation(cli_mock_server: str, tmp_path: Path) -> None:
    cfg = tmp_path / "endpoints.yaml"
    cfg.write_text(
        f"""
security:
  allow_private_networks: true
endpoints:
  - name: Local Healthy
    url: {cli_mock_server}/healthy
    expected_status: 200
""",
        encoding="utf-8",
    )
    val_ok = runner.invoke(app, ["config", "validate", str(cfg)])
    assert val_ok.exit_code == 0
    assert "Valid configuration" in val_ok.stdout

    res = runner.invoke(app, ["check", "--config", str(cfg)])
    assert res.exit_code == 0
    assert "Local Healthy" in res.stdout

    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("monitoring:\n  timeout: -5\n", encoding="utf-8")
    val_bad = runner.invoke(app, ["config", "validate", str(bad_cfg)])
    assert val_bad.exit_code == 2


def test_cli_monitor_history_and_report(cli_mock_server: str, tmp_path: Path) -> None:
    db_file = tmp_path / "cli_history.db"
    cfg = tmp_path / "monitor.yaml"
    cfg.write_text(
        f"""
monitoring:
  interval: 0.01
  timeout: 5
security:
  allow_private_networks: true
endpoints:
  - name: Healthy API
    url: {cli_mock_server}/healthy
    expected_status: 200
""",
        encoding="utf-8",
    )

    mon_res = runner.invoke(
        app,
        ["monitor", str(cfg), "--cycles", "2", "--interval", "0.01", "--db", str(db_file)],
    )
    assert mon_res.exit_code == 0
    assert "100.00%" in mon_res.stdout
    assert db_file.exists()

    hist_res = runner.invoke(app, ["history", "--db", str(db_file)])
    assert hist_res.exit_code == 0
    assert "Healthy API" in hist_res.stdout
    assert "100.00%" in hist_res.stdout

    rep_json = runner.invoke(app, ["report", "--db", str(db_file), "--format", "json"])
    assert rep_json.exit_code == 0
    rep_data = json.loads(rep_json.stdout)
    assert rep_data["summary"]["total_checks"] == 2

    csv_file = tmp_path / "hist.csv"
    rep_csv = runner.invoke(
        app,
        ["report", "--db", str(db_file), "--format", "csv", "--output", str(csv_file)],
    )
    assert rep_csv.exit_code == 0
    assert csv_file.exists()


def test_cli_workflow_run(cli_mock_server: str, tmp_path: Path) -> None:
    wf = tmp_path / "wf.yaml"
    wf.write_text(
        f"""
name: CLI Login Workflow
steps:
  - name: Login
    url: {cli_mock_server}/login
    method: POST
    extract:
      auth_token: token
  - name: Profile
    url: {cli_mock_server}/profile
    headers:
      Authorization: "Bearer {{{{auth_token}}}}"
    required_fields:
      - id
      - name
""",
        encoding="utf-8",
    )
    wf_report = tmp_path / "wf_report.json"
    res = runner.invoke(
        app,
        ["workflow", "run", str(wf), "--allow-private", "--report", str(wf_report)],
    )
    assert res.exit_code == 0
    assert "PASSED" in res.stdout
    assert wf_report.exists()


def test_cli_check_requires_url_or_config() -> None:
    res = runner.invoke(app, ["check"])
    assert res.exit_code == 2

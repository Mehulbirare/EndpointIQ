"""Continuous monitoring with SQLite history, uptime calculation, and JSON report export."""

from __future__ import annotations

import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from endpointiq import EndpointIQ


class _FlakyAPI(BaseHTTPRequestHandler):
    cycle = 0

    def do_GET(self) -> None:
        _FlakyAPI.cycle += 1
        code = 503 if _FlakyAPI.cycle == 1 else 200
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok": true}' if code == 200 else b'{"error": "temporary"}')

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FlakyAPI)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "monitor.db"
            with EndpointIQ(allow_private_networks=True, storage_path=db_path) as client:
                client.add_endpoint(
                    name="Orders API",
                    url=f"http://127.0.0.1:{port}/orders",
                    expected_status=200,
                )
                report = client.monitor(
                    max_cycles=3,
                    interval=0.05,
                    on_event=lambda ev: print(f"EVENT [{ev.event_type.value}]: {ev.message}"),
                )
                uptime = client.get_uptime(endpoint_name="Orders API")
                print(f"Cycles: {report.cycles_completed}, Uptime: {uptime.uptime_percentage}%")
                print(client.export_report(client.get_history(), format="json"))
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()

"""Basic EndpointIQ health check and response validation example using a local mock server."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from endpointiq import EndpointIQ


class _MockAPI(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/api/users":
            body = b'{"id": 1, "name": "Alice", "email": "alice@example.com", "status": "active"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Server-Timing", "app;dur=4.2")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(503)
            self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockAPI)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with EndpointIQ(allow_private_networks=True) as client:
            client.add_endpoint(
                name="Users API",
                url=f"http://127.0.0.1:{port}/api/users",
                method="GET",
                expected_status=200,
            )
            client.add_endpoint(
                name="Billing API",
                url=f"http://127.0.0.1:{port}/api/billing",
                method="GET",
                expected_status=200,
            )

            results = client.check_all()
            for result in results:
                print(f"{result.name}: {result.status.value} ({result.response_time:.2f} ms)")
                if result.status_code == 200:
                    validation = result.validate_json(
                        required_fields=["id", "name", "email"],
                        expected_values={"status": "active"},
                    )
                    print(f"  JSON valid: {validation.is_valid}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()

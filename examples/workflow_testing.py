"""Multi-step API workflow testing example (login -> token -> profile -> orders)."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from endpointiq import EndpointIQ, HttpMethod, WorkflowBuilder


class _WorkflowMockServer(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        if self.path == "/auth/login":
            body = b'{"access_token": "demo-jwt-token", "user": {"id": 101}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self) -> None:
        if self.headers.get("Authorization") != "Bearer demo-jwt-token":
            self.send_response(401)
            self.end_headers()
            return
        if self.path == "/users/101":
            body = b'{"id": 101, "name": "Alice", "status": "active"}'
        elif self.path == "/users/101/orders":
            body = b'{"orders": [{"id": "ORD-1", "total": 99.5}]}'
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _WorkflowMockServer)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        base_url = f"http://127.0.0.1:{port}"
        workflow = (
            WorkflowBuilder("Login to Orders Workflow")
            .add_step(
                "Login",
                f"{base_url}/auth/login",
                method=HttpMethod.POST,
                json={"username": "alice", "password": "secret"},
                extract={"auth_token": "$.access_token", "user_id": "user.id"},
                required_fields=["access_token", "user.id"],
            )
            .add_step(
                "Fetch Profile",
                f"{base_url}/users/{{{{user_id}}}}",
                headers={"Authorization": "Bearer {{auth_token}}"},
                expected_values={"status": "active"},
            )
            .add_step(
                "Fetch Orders",
                f"{base_url}/users/{{{{user_id}}}}/orders",
                headers={"Authorization": "Bearer {{auth_token}}"},
                required_fields=["orders[0].id"],
            )
            .build()
        )

        with EndpointIQ(allow_private_networks=True) as client:
            report = client.run_workflow(workflow)
            print(
                f"Workflow passed={report.success}, "
                f"steps={report.passed_steps}/{report.total_steps}"
            )
            for step in report.steps:
                print(f"  [{step.status.value}] {step.step_name} ({step.duration_ms:.2f} ms)")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()

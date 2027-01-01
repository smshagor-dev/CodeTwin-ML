"""Explicitly approved single-destination local fixture HTTP observer.

Not a general forwarding or TLS interception proxy. Accepts only an exact
approved loopback fixture URL (GET/HEAD), never CONNECT, never credentials,
never redirects. Returns capped benign response bodies and metadata only.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import time
from typing import Any, Callable

from api_contract_fixtures import encoded, endpoint, require, MAX_RESPONSE

MAX_CONTRACT = 4096


def build_plan(contract: Any) -> dict[str, Any]:
    require(isinstance(contract, dict)
            and set(contract) == {"target", "listen_port", "max_requests", "duration_seconds",
                                  "synthetic_data_confirmed"},
            "Supply the exact fixture URL, listen port, limits and synthetic confirmation.")
    require(contract["synthetic_data_confirmed"] is True, "Confirm isolated synthetic fixture data.")
    host, port, path = endpoint(contract["target"])
    listen_port = contract["listen_port"]
    limit = contract["max_requests"]
    duration = contract["duration_seconds"]
    require(type(listen_port) is int and 0 <= listen_port <= 65535
            and listen_port != port, "Use a separate loopback listener port (0 selects one).")
    require(type(limit) is int and 1 <= limit <= 8, "Maximum 1–8 incoming requests.")
    require(type(duration) is int and 1 <= duration <= 30, "Maximum duration 1–30 seconds.")
    plan = {"version": 1, "host": host, "port": port, "path": path,
            "listen_host": "127.0.0.1", "listen_port": listen_port,
            "request_limit": limit, "duration_seconds": duration, "methods": ["GET", "HEAD"]}
    plan["digest"] = hashlib.sha256(encoded(plan)).hexdigest()
    return plan


def serve(contract: Any, approved_digest: str,
          ready: Callable[[int], None] | None = None) -> dict[str, Any]:
    plan = build_plan(contract)
    require(approved_digest == plan["digest"], "Plan changed or exact digest was not approved.")
    observations: list[dict[str, Any]] = []
    authority = f'[{plan["host"]}]' if ":" in plan["host"] else plan["host"]
    exact_url = f'http://{authority}:{plan["port"]}{plan["path"]}'

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(2)

        def log_message(self, *_):
            pass

        def send_safe(self, status: int, body: bytes = b"", kind: str = "text/plain") -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            self.close_connection = True

        def reject(self) -> None:
            observations.append({"method": "blocked", "status": 403, "outcome": "outside_plan"})
            self.send_safe(403)

        def do_CONNECT(self) -> None:
            self.reject()

        def do_POST(self) -> None:
            self.reject()

        do_PUT = do_POST
        do_PATCH = do_POST
        do_DELETE = do_POST
        do_OPTIONS = do_POST
        do_TRACE = do_POST

        def do_HEAD(self) -> None:
            self.do_GET()

        def do_GET(self) -> None:
            if (self.path not in (exact_url, plan["path"])
                    or self.headers.get("Authorization") is not None
                    or self.headers.get("Proxy-Authorization") is not None
                    or self.headers.get("Cookie") is not None
                    or self.headers.get("Transfer-Encoding") is not None
                    or self.headers.get("Content-Length") not in (None, "0")):
                self.reject()
                return
            upstream = http.client.HTTPConnection(plan["host"], plan["port"], timeout=2)
            try:
                # The destination and all forwarded headers are fixed by the plan.
                upstream.request(self.command, plan["path"], headers={"Accept": "application/json, text/plain"})
                response = upstream.getresponse()
                body = response.read(MAX_RESPONSE + 1)
                status = response.status
                if len(body) > MAX_RESPONSE or status < 200 or 300 <= status < 400:
                    observations.append({"method": self.command, "status": status, "outcome": "inconclusive"})
                    self.send_safe(502)
                    return
                kind = (response.getheader("Content-Type") or "").split(";")[0].strip().lower()
                if kind not in ("application/json", "text/plain"):
                    kind = "application/octet-stream"
                observations.append({"method": self.command, "status": status, "body_bytes": len(body),
                                     "outcome": "observed"})
                self.send_safe(status, body, kind)
            except (OSError, http.client.HTTPException):
                observations.append({"method": self.command, "status": None, "outcome": "transport_failure"})
                try:
                    self.send_safe(502)
                except OSError:
                    pass
            finally:
                upstream.close()

    class BoundedServer(HTTPServer):
        accepted_connections = 0

        def get_request(self):
            request = super().get_request()
            self.accepted_connections += 1
            return request

    with BoundedServer(("127.0.0.1", plan["listen_port"]), Handler) as server:
        server.timeout = 0.2
        if ready is not None:
            ready(server.server_port)
        deadline = time.monotonic() + plan["duration_seconds"]
        # Count even rejected/malformed incoming connections against the budget.
        # HTTPServer is serial, and every handler forces the connection to close.
        while server.accepted_connections < plan["request_limit"] and time.monotonic() < deadline:
            server.handle_request()
        return {"plan_digest": plan["digest"], "listener_port": server.server_port,
                "observations": observations, "request_limit": plan["request_limit"],
                "accepted_connections": server.accepted_connections,
                "limitations": "Single local fixture, no TLS MITM, capture editing, credentials or arbitrary forwarding."}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("contract", type=Path)
    parser.add_argument("--approve-digest")
    args = parser.parse_args()
    with args.contract.open("rb") as stream:
        raw = stream.read(MAX_CONTRACT + 1)
    require(len(raw) <= MAX_CONTRACT, "Contract exceeds size limit.")
    contract = json.loads(raw)
    if args.approve_digest:
        result = serve(contract, args.approve_digest,
                       lambda port: print(f"Fixture observer listening at 127.0.0.1:{port}", flush=True))
    else:
        result = build_plan(contract)
    print(json.dumps(result, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()

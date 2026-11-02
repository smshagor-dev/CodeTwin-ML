"""Loopback-only, ephemeral synthetic commerce lab. Never use real credentials/data."""
import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


def serve(port=9087, fixed=False):
    states = {}
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass  # Do not log bearer credentials or test payloads.

        def do_GET(self):
            self.handle_request()

        def do_POST(self):
            self.handle_request()

        def handle_request(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return self.reply(400, {"error": "invalid Content-Length"})
            if length < 0 or length > 16384:
                return self.reply(413, {"error": "bounded synthetic payload required"})
            try:
                body = json.loads(self.rfile.read(length)) if length else {}
                if not isinstance(body, dict):
                    raise ValueError("object required")
            except (ValueError, UnicodeDecodeError):
                return self.reply(400, {"error": "invalid JSON"})
            path = urlsplit(self.path)
            role, tenant = {
                "Bearer synthetic-user-secret": ("user", "tenant-a"),
                "Bearer synthetic-admin-secret": ("admin", "tenant-a"),
                "Bearer synthetic-other-secret": ("user", "tenant-b"),
            }.get(self.headers.get("Authorization"), ("anonymous", ""))
            if self.command == "GET" and path.path == "/":
                return self.reply(200, "<a href='/shop'>Shop</a><script src='/app.js'></script><a href='/openapi.json'>API</a>", "text/html")
            if path.path == "/app.js":
                return self.reply(200, "fetch('/legacy/cashback', {method:'POST'}); fetch('/admin/orders');", "application/javascript")
            if path.path == "/shop":
                return self.reply(200, "Synthetic shop", "text/html")
            if path.path == "/openapi.json":
                return self.reply(200, {"openapi": "3.0.0", "info": {"title": "Synthetic commerce lab", "version": "1"}, "paths": {"/admin/orders": {"get": {"responses": {"200": {"description": "Admin only"}}}}}})
            if path.path == "/admin/orders":
                return self.reply(200 if role == "admin" else 401 if role == "anonymous" else 403, {"allowed": role == "admin"})
            if path.path == "/tenant-a/orders":
                return self.reply(401 if role == "anonymous" else 403 if tenant != "tenant-a" else 200, {"tenant": "tenant-a", "synthetic": True})
            if role == "anonymous":
                return self.reply(401, {"error": "synthetic identity required"})
            if tenant != "tenant-a":
                return self.reply(403, {"error": "cross-tenant access denied"})
            case = parse_qs(path.query).get("case", [""])[0] if path.path == "/state" else body.get("transaction_id", "")
            if not isinstance(case, str) or not case.startswith(("p2-", "lab-")) or len(case) > 120:
                return self.reply(400, {"error": "synthetic P2 case ID required"})
            with lock:
                if case not in states and len(states) >= 1000:
                    return self.reply(429, {"error": "ephemeral lab case limit reached; restart lab"})
                state = states.setdefault(case, {"phase": "created", "paid": False, "credits": 0, "refunded": False, "admin_count": 0, "admin_role": "none"})
                status = 200
                if path.path == "/state" and self.command == "GET":
                    pass
                elif body.get("tenant") != tenant:
                    status = 403
                elif self.command != "POST":
                    status = 405
                elif path.path == "/pay":
                    if fixed and state["phase"] != "created":
                        status = 409
                    else:
                        state.update(paid=True, phase="settled")
                elif path.path == "/legacy/cashback":
                    if fixed and (not state["paid"] or state["credits"] > 0 or state["phase"] != "settled"):
                        status = 409
                    else:
                        state.update(credits=state["credits"] + 1, phase="rewarded")
                elif path.path == "/refund":
                    if not state["paid"] or state["refunded"] or state["phase"] != "settled":
                        status = 409
                    else:
                        state.update(refunded=True, phase="refunded")
                elif path.path == "/admin/reward":
                    if role != "admin":
                        status = 403
                    elif state["phase"] != "created":
                        status = 409
                    else:
                        state.update(admin_count=1, admin_role=role, phase="admin_rewarded")
                else:
                    status = 404
                self.reply(status, dict(state))

        def reply(self, status, body, content_type="application/json"):
            data = (json.dumps(body) if content_type == "application/json" else body).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    print(f"Synthetic P2 lab: http://127.0.0.1:{server.server_address[1]} ({'fixed' if fixed else 'vulnerable'}). Ctrl+C stops and discards all state.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9087)
    parser.add_argument("--fixed", action="store_true")
    args = parser.parse_args()
    serve(args.port, args.fixed)

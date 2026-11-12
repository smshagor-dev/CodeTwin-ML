"""Loopback-only synthetic remediation lab. Reloads logic.py when it changes so an
approved patch takes effect on the same origin. Never use real credentials or data."""
import argparse
import importlib
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
TOKENS = {
    "Bearer synthetic-user-secret": ("user", "tenant-a"),
    "Bearer synthetic-admin-secret": ("admin", "tenant-a"),
}


def serve(port):
    import sys

    # Bytecode caches key on whole-second mtimes; a same-second patch must not run stale code.
    sys.dont_write_bytecode = True
    sys.path.insert(0, HERE)
    import logic

    lock = threading.Lock()
    states = {}
    loaded = {"mtime": os.path.getmtime(os.path.join(HERE, "logic.py"))}

    def current():
        mtime = os.path.getmtime(os.path.join(HERE, "logic.py"))
        if mtime != loaded["mtime"]:
            importlib.reload(logic)
            loaded["mtime"] = mtime
        return logic

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            self.handle_request()

        def do_POST(self):
            self.handle_request()

        def reply(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def handle_request(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0 or length > 16384:
                    raise ValueError
                body = json.loads(self.rfile.read(length)) if length else {}
            except ValueError:
                return self.reply(400, {"error": "invalid request"})
            role, tenant = TOKENS.get(self.headers.get("Authorization"), ("anonymous", ""))
            path = urlsplit(self.path)
            if role == "anonymous":
                return self.reply(401, {"error": "authentication required"})
            case = parse_qs(path.query).get("case", [""])[0] if path.path == "/state" else body.get("transaction_id", "")
            if not isinstance(case, str) or not case or len(case) > 120:
                return self.reply(400, {"error": "synthetic case id required"})
            with lock:
                if case not in states and len(states) >= 1000:
                    return self.reply(429, {"error": "restart lab"})
                lg = current()
                s = states.setdefault(case, lg.new_state())
                if path.path == "/state" and self.command == "GET":
                    return self.reply(200, dict(s))
                if self.command != "POST" or body.get("tenant") != tenant:
                    return self.reply(403, {"error": "forbidden"})
                op = {"/pay": lg.pay, "/cashback": lg.cashback}.get(path.path)
                if op is None:
                    return self.reply(404, {})
                return self.reply(op(s), dict(s))

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    print(f"Synthetic remediation lab: http://127.0.0.1:{server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9088)
    serve(parser.parse_args().port)

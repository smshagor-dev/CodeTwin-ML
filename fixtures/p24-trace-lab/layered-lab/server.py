"""Loopback-only synthetic layered lab. Reloads changed modules so an approved patch takes
effect on the same origin while the synthetic database survives. Never use real data."""
import argparse
import importlib
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
TOKENS = {
    "Bearer synthetic-user-secret": ("user", "tenant-a"),
    "Bearer synthetic-admin-secret": ("admin", "tenant-a"),
}
# Dependency order: a module is reloaded after everything it imports.
MODULES = [
    "repositories.payment_repository",
    "repositories.wallet_repository",
    "repositories.refund_repository",
    "services.cashback_service",
    "services.refund_service",
    "controllers.cashback_controller",
    "controllers.admin_controller",
    "app",
]


def module_path(name):
    return os.path.join(HERE, *name.split(".")) + ".py"


def serve(port):
    # Bytecode caches key on whole-second mtimes; a same-second patch must not run stale code.
    sys.dont_write_bytecode = True
    sys.path.insert(0, HERE)
    import db

    modules = {name: importlib.import_module(name) for name in MODULES}
    stamps = {name: os.path.getmtime(module_path(name)) for name in MODULES}

    def current_app():
        changed = [n for n in MODULES if os.path.getmtime(module_path(n)) != stamps[n]]
        if changed:
            for name in MODULES:
                modules[name] = importlib.reload(modules[name])
                stamps[name] = os.path.getmtime(module_path(name))
        return modules["app"].app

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
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                return self.reply(400, {"error": "invalid request"})
            role, tenant = TOKENS.get(self.headers.get("Authorization"), ("anonymous", ""))
            if role == "anonymous":
                return self.reply(401, {"error": "authentication required"})
            url = urlsplit(self.path)
            case = body.get("transaction_id") or parse_qs(url.query).get("case", [""])[0]
            if not isinstance(case, str) or len(case) > 120:
                return self.reply(400, {"error": "invalid synthetic case id"})
            ctx = {"role": role, "tenant": tenant, "body": body, "case": case, "params": {}}
            with db.lock:
                try:
                    status, payload = current_app().dispatch(self.command, url.path, ctx)
                except Exception:  # A broken patch must surface as a server error, not a hang.
                    return self.reply(500, {"error": "lab error"})
            return self.reply(status, payload)

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    print(f"Synthetic layered lab: http://127.0.0.1:{server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9089)
    serve(parser.parse_args().port)

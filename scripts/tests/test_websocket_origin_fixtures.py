import base64
import hashlib
import importlib
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "security"))
try:
    fixture = importlib.import_module("websocket_origin_fixtures")
    coverage = importlib.import_module("wstg_coverage")
finally:
    sys.path.pop(0)


def contract(port=8000):
    return {"target": f"http://127.0.0.1:{port}/__codetwin_fixture__/ws",
            "allowed_origin": "https://allowed.fixture.invalid",
            "synthetic_data_confirmed": True}


class WebSocketFixtureTests(unittest.TestCase):
    def test_digest_and_scope(self):
        plan = fixture.build_plan(contract())
        self.assertEqual(plan, fixture.build_plan(contract()))
        self.assertEqual(plan["request_limit"], 2)
        with self.assertRaises(ValueError):
            fixture.execute(contract(), "not-reviewed")
        candidate = contract()
        candidate["target"] = "http://example.test:80/__codetwin_fixture__/ws"
        with self.assertRaises(ValueError):
            fixture.build_plan(candidate)
        candidate = contract()
        candidate["allowed_origin"] = "https://allowed.fixture.invalid/path"
        with self.assertRaises(ValueError):
            fixture.build_plan(candidate)

    def test_real_handshake_positive_and_negative_controls(self):
        observed = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                observed.append(self.headers["Origin"])
                if self.headers["Origin"] != "https://allowed.fixture.invalid":
                    self.send_response(403)
                    self.end_headers()
                    return
                key = self.headers["Sec-WebSocket-Key"]
                accept = base64.b64encode(hashlib.sha1((key + fixture.GUID).encode("ascii")).digest()).decode()
                self.send_response(101)
                self.send_header("Connection", "Upgrade")
                self.send_header("Upgrade", "websocket")
                self.send_header("Sec-WebSocket-Accept", accept)
                self.end_headers()

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                candidate = contract(server.server_port)
                plan = fixture.build_plan(candidate)
                result = fixture.execute(candidate, plan["digest"])
                self.assertEqual(result["requests_attempted"], 2)
                self.assertEqual(result["results"][0]["verdict"], "baseline_handshake_verified")
                self.assertEqual(result["results"][1]["verdict"], "negative_origin_denied")
                self.assertEqual(observed, [candidate["allowed_origin"], fixture.NEGATIVE_ORIGIN])
                self.assertEqual(coverage.summarize("websocket", result), "fixture_controls_reported")
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()

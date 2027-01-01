import http.client
import importlib
import queue
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "security"))
try:
    fixture = importlib.import_module("loopback_fixture_proxy")
finally:
    sys.path.pop(0)


def contract(port=8000):
    return {"target": f"http://127.0.0.1:{port}/__codetwin_fixture__/read",
            "listen_port": 0, "max_requests": 3, "duration_seconds": 5,
            "synthetic_data_confirmed": True}


class LoopbackProxyTests(unittest.TestCase):
    def test_digest_and_scope(self):
        plan = fixture.build_plan(contract())
        self.assertEqual(plan, fixture.build_plan(contract()))
        with self.assertRaises(ValueError):
            fixture.serve(contract(), "not-reviewed")
        candidate = contract()
        candidate["target"] = "http://example.test:80/__codetwin_fixture__/read"
        with self.assertRaises(ValueError):
            fixture.build_plan(candidate)

    def test_exact_target_only_no_connect_or_external_forwarding(self):
        upstream = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                upstream.append(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Set-Cookie", "fixture=secret")
                self.end_headers()
                self.wfile.write(b"fixture")

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            upstream_thread = threading.Thread(target=server.serve_forever)
            upstream_thread.start()
            ready, output = queue.Queue(), queue.Queue()
            candidate = contract(server.server_port)
            plan = fixture.build_plan(candidate)
            proxy_thread = threading.Thread(target=lambda: output.put(
                fixture.serve(candidate, plan["digest"], ready.put)))
            proxy_thread.start()
            try:
                port = ready.get(timeout=3)
                for method, path, expected in (
                    ("GET", "http://example.test:80/", 403),
                    ("CONNECT", "example.test:443", 403),
                    ("GET", candidate["target"], 200),
                ):
                    client = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    try:
                        client.request(method, path)
                        response = client.getresponse()
                        self.assertEqual(response.status, expected)
                        body = response.read()
                        if expected == 200:
                            self.assertEqual(body, b"fixture")
                            self.assertIsNone(response.getheader("Set-Cookie"))
                    finally:
                        client.close()
                result = output.get(timeout=3)
                self.assertEqual(upstream, [plan["path"]])
                self.assertEqual(len(result["observations"]), 3)
            finally:
                proxy_thread.join(timeout=6)
                server.shutdown()
                upstream_thread.join()


if __name__ == "__main__":
    unittest.main()

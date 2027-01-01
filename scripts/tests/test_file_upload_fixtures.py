import importlib
import sys
import threading
import unittest
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "security"))
try:
    fixture = importlib.import_module("file_upload_fixtures")
    coverage = importlib.import_module("wstg_coverage")
finally:
    sys.path.pop(0)


def contract(port=8000):
    return {"target": f"http://127.0.0.1:{port}/__codetwin_fixture__/upload",
            "max_file_bytes": 64, "validation_only_confirmed": True}


class UploadFixtureTests(unittest.TestCase):
    def test_exact_approval_and_loopback_policy(self):
        plan = fixture.build_plan(contract())
        self.assertEqual(plan, fixture.build_plan(contract()))
        self.assertEqual(plan["request_limit"], 4)
        with self.assertRaises(ValueError):
            fixture.execute(contract(), "not-reviewed")
        candidate = contract()
        candidate["validation_only_confirmed"] = False
        with self.assertRaises(ValueError):
            fixture.build_plan(candidate)
        candidate = contract()
        candidate["target"] = "http://example.test:80/__codetwin_fixture__/upload"
        with self.assertRaises(ValueError):
            fixture.build_plan(candidate)

    def test_real_multipart_controls(self):
        observed = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                content_type = self.headers["Content-Type"]
                body = self.rfile.read(int(self.headers["Content-Length"]))
                message = BytesParser(policy=policy.default).parsebytes(
                    f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode() + body)
                parts = list(message.iter_parts())
                part = parts[0]
                data = part.get_payload(decode=True)
                observed.append((self.path, part.get_filename(), part.get_content_type(), len(data)))
                status = (415 if part.get_content_type() != "text/plain" or not part.get_filename().endswith(".txt")
                          else 413 if len(data) > 64 else 204)
                self.send_response(status)
                self.end_headers()

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                candidate = contract(server.server_port)
                plan = fixture.build_plan(candidate)
                result = fixture.execute(candidate, plan["digest"])
                self.assertEqual(result["requests_attempted"], 4)
                self.assertEqual(result["results"][0]["verdict"], "baseline_accepted")
                self.assertTrue(all(item["verdict"] == "rejected" for item in result["results"][1:]))
                self.assertTrue(all(path == plan["path"] for path, *_ in observed))
                self.assertEqual(observed[-1][-1], 65)
                self.assertEqual(coverage.summarize("upload", result), "fixture_controls_reported")
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()

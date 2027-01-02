import importlib.util
import json
import sys
from pathlib import Path
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SPEC = importlib.util.spec_from_file_location(
    "api_contract_fixtures",
    Path(__file__).resolve().parents[1] / "security" / "api_contract_fixtures.py",
)
assert SPEC and SPEC.loader
fixture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixture)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "security"))
try:
    import wstg_coverage as coverage
finally:
    sys.path.pop(0)


def contract(port=8000):
    return {
        "target": f"http://127.0.0.1:{port}/__codetwin_fixture__/validate",
        "synthetic_data_confirmed": True,
        "schema": {
            "type": "object",
            "required": ["name", "count"],
            "additionalProperties": False,
            "properties": {
                "name": {"type": "string", "minLength": 2, "maxLength": 4},
                "count": {"type": "integer", "minimum": 1, "maximum": 3},
                "active": {"type": "boolean"},
            },
        },
        "baseline": {"name": "demo", "count": 2, "active": True},
    }


class FixtureTests(unittest.TestCase):
    def test_digest_deterministic_and_cases_differ(self):
        plan = fixture.build_plan(contract())
        self.assertEqual(plan, fixture.build_plan(contract()))
        self.assertEqual(plan["cases"][0]["expected"], "accept")
        self.assertGreater(plan["request_limit"], 5)
        self.assertLessEqual(plan["request_limit"], fixture.MAX_CASES)
        for case in plan["cases"][1:]:
            self.assertNotEqual(case["body"], plan["cases"][0]["body"])

    def test_rejects_unapproved_remote_and_unsupported_schema(self):
        for target in ("http://example.test:80/__codetwin_fixture__/validate",
                       "http://127.0.0.1:8000/admin",
                       "http://127.0.0.1:8000/__codetwin_fixture__/../admin"):
            candidate = contract()
            candidate["target"] = target
            with self.assertRaises(ValueError):
                fixture.build_plan(candidate)
        candidate = contract()
        candidate["schema"]["properties"]["name"]["pattern"] = ".*"
        with self.assertRaises(ValueError):
            fixture.build_plan(candidate)
        with self.assertRaises(ValueError):
            fixture.execute(contract(), "not-approved")

    def test_redirect_is_inconclusive_and_stops_before_negative_cases(self):
        observed = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                observed.append(self.path)
                self.send_response(302)
                self.send_header("Location", "http://example.test/never-followed")
                self.end_headers()

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                candidate = contract(server.server_port)
                plan = fixture.build_plan(candidate)
                result = fixture.execute(candidate, plan["digest"])
                self.assertEqual(len(observed), 1)
                self.assertEqual(result["requests_attempted"], 1)
                self.assertEqual(result["results"][0]["verdict"], "inconclusive")
            finally:
                server.shutdown()
                thread.join()

    def test_real_loopback_validation_and_baseline_control(self):
        observed = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                observed.append((self.path, body))
                valid = (set(body) == {"name", "count", "active"}
                         and isinstance(body["name"], str) and 2 <= len(body["name"]) <= 4
                         and type(body["count"]) is int and 1 <= body["count"] <= 3
                         and type(body["active"]) is bool)
                self.send_response(204 if valid else 422)
                self.end_headers()

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                candidate = contract(server.server_port)
                plan = fixture.build_plan(candidate)
                with self.assertRaises(ValueError):
                    fixture.execute(candidate, "different")
                self.assertEqual(observed, [])
                result = fixture.execute(candidate, plan["digest"])
                self.assertEqual(len(observed), plan["request_limit"])
                self.assertEqual(result["results"][0]["verdict"], "baseline_accepted")
                self.assertTrue(all(item["verdict"] == "rejected" for item in result["results"][1:]))
                self.assertTrue(all(path == plan["path"] for path, _ in observed))
                self.assertEqual(coverage.summarize("api", result), "fixture_controls_reported")
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()

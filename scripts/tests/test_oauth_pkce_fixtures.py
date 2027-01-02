import importlib
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "security"))
try:
    fixture = importlib.import_module("oauth_pkce_fixtures")
    coverage = importlib.import_module("wstg_coverage")
finally:
    sys.path.pop(0)


def contract(port=8000):
    root = f"http://127.0.0.1:{port}/__codetwin_fixture__"
    return {"authorization_url": root + "/authorize", "token_url": root + "/token",
            "redirect_uri": root + "/callback", "synthetic_data_confirmed": True}


class OAuthFixtureTests(unittest.TestCase):
    def test_digest_and_state_control(self):
        plan = fixture.build_plan(contract())
        self.assertEqual(plan, fixture.build_plan(contract()))
        self.assertEqual(plan["request_limit"], 5)
        with self.assertRaises(ValueError):
            fixture.execute(contract(), "not-reviewed")
        candidate = contract()
        candidate["token_url"] = "http://127.0.0.1:9000/__codetwin_fixture__/token"
        with self.assertRaises(ValueError):
            fixture.build_plan(candidate)
        self.assertIsNone(fixture.parse_code(302, contract()["redirect_uri"] + "?code=x&state=wrong",
                                             contract()["redirect_uri"], "expected"))

    def test_real_loopback_authorization_redirect_and_pkce_controls(self):
        codes = {}
        observed = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                observed.append(self.path.split("?")[0])
                params = parse_qs(urlsplit(self.path).query)
                redirect = params["redirect_uri"][0]
                if redirect != candidate["redirect_uri"]:
                    self.send_response(400)
                    self.end_headers()
                    return
                code = f"synthetic-{len(observed)}"
                codes[code] = params["code_challenge"][0]
                self.send_response(302)
                self.send_header("Location", redirect + "?" + urlencode({"code": code, "state": params["state"][0]}))
                self.end_headers()

            def do_POST(self):
                observed.append(self.path)
                params = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
                code = params["code"][0]
                expected = codes.pop(code, None)
                valid = expected == fixture.challenge(params["code_verifier"][0])
                body = json.dumps({"access_token": "fixture-secret", "token_type": "Bearer"} if valid
                                  else {"error": "invalid_grant"}).encode()
                self.send_response(200 if valid else 400)
                self.end_headers()
                self.wfile.write(body)

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            candidate = contract(server.server_port)
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                plan = fixture.build_plan(candidate)
                result = fixture.execute(candidate, plan["digest"])
                self.assertEqual(result["requests_attempted"], 5)
                self.assertEqual([item["verdict"] for item in result["results"]],
                                 ["baseline_token_observed", "redirect_denied", "incorrect_verifier_denied"])
                self.assertNotIn("fixture-secret", json.dumps(result))
                self.assertNotIn("/__codetwin_fixture__/callback", observed)
                self.assertEqual(coverage.summarize("oauth", result), "fixture_controls_reported")
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()

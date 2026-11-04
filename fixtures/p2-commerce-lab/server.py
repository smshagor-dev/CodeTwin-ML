"""Loopback-only, ephemeral synthetic commerce lab. Never use real credentials/data."""
import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


P23_VULNS = ("admin_open", "tenant_open", "bola_open", "unsettled_cashback", "duplicate_reward",
              "refund_open", "approval_skip", "order_open", "race", "oracle_down",
              "entitlement_open", "quota_open")


def saas(handler, body, path, states, lock, vulns, role, tenant):
    """Synthetic SaaS subscription: plan entitlements and usage quotas per tenant account."""
    if role not in ("user", "admin"):
        return handler.reply(401 if role in ("anonymous", "expired") else 403, {"error": "forbidden"})
    p = path.path
    case = parse_qs(path.query).get("case", [""])[0] if p == "/saas/state" else body.get("account_id", "")
    if not isinstance(case, str) or not case or len(case) > 120:
        return handler.reply(400, {"error": "synthetic account id required"})
    fresh = {"plan": "free", "seat_limit": 1, "seats_used": 0, "export_quota": 1,
             "exports_used": 0, "premium_used": False}
    with lock:
        if "saas:" + case not in states and len(states) >= 1000:
            return handler.reply(429, {"error": "restart lab"})
        s = states.setdefault("saas:" + case, dict(fresh))
        if p == "/saas/state" and handler.command == "GET":
            if "oracle_down" in vulns:
                return handler.reply(503, {"error": "oracle offline"})
            return handler.reply(200, dict(s))
        if handler.command != "POST" or tenant != "tenant-a" or body.get("tenant") != "tenant-a":
            return handler.reply(403, {"error": "forbidden"})
        if p == "/saas/upgrade":
            s.update(plan="pro", seat_limit=3, export_quota=3)
            ok = True
        elif p == "/saas/seats":
            ok = "quota_open" in vulns or s["seats_used"] < s["seat_limit"]
            ok and s.update(seats_used=s["seats_used"] + 1)
        elif p == "/saas/export":
            ok = "quota_open" in vulns or s["exports_used"] < s["export_quota"]
            ok and s.update(exports_used=s["exports_used"] + 1)
        elif p == "/saas/premium":
            ok = "entitlement_open" in vulns or s["plan"] == "pro"
            ok and s.update(premium_used=True)
        else:
            return handler.reply(404, {})
        # 402 = plan does not include the feature; 429 = usage quota exhausted.
        return handler.reply(200 if ok else 402 if p == "/saas/premium" else 429, dict(s))


def p23(handler, body, path, states, lock, vulns):
    """P2.3 workflow/authorization lab mirroring crates/web-security-testing/tests/p23_intelligence_lab.rs."""
    import time
    who, role, tenant = {
        "Bearer synthetic-user-secret": ("regular", "user", "tenant-a"),
        "Bearer synthetic-user2-secret": ("regular-2", "user", "tenant-a"),
        "Bearer synthetic-admin-secret": ("admin", "admin", "tenant-a"),
        "Bearer synthetic-support-secret": ("support", "privileged", "tenant-a"),
        "Bearer synthetic-other-secret": ("other", "user", "tenant-b"),
        "Bearer synthetic-expired-secret": ("expired", "expired", "tenant-a"),
    }.get(handler.headers.get("Authorization"), ("anonymous", "anonymous", ""))
    authed = role not in ("anonymous", "expired")
    deny = lambda ok: 200 if ok else 403 if authed else 401
    p = path.path
    if p.startswith("/saas/"):
        return saas(handler, body, path, states, lock, vulns, role, tenant)
    if p in ("/admin/orders", "/api/v2/admin/audit"):
        ok = role == "admin" or (authed and "admin_open" in vulns)
        return handler.reply(deny(ok), {"allowed": ok})
    if p == "/tenant-a/orders":
        return handler.reply(deny(authed and (tenant == "tenant-a" or "tenant_open" in vulns)), {"tenant": "tenant-a"})
    if p == "/accounts/regular/profile":
        return handler.reply(deny(authed and tenant == "tenant-a" and (who == "regular" or role == "admin" or "bola_open" in vulns)), {"owner": "regular"})
    if p not in ("/state", "/pay", "/cashback", "/refund/request", "/refund/approve", "/refund", "/admin/reward"):
        return None
    if not authed:
        return handler.reply(401, {"error": "authentication required"})
    fresh = lambda c: states.setdefault(c, {"phase": "created", "paid": False, "credits": 0, "refunded": False,
                                            "approved": False, "admin_count": 0, "admin_role": "none"})
    if p == "/state":
        if "oracle_down" in vulns:
            return handler.reply(503, {"error": "oracle offline"})
        case = parse_qs(path.query).get("case", [""])[0]
        if not case or len(case) > 120:
            return handler.reply(400, {"error": "case required"})
        with lock:
            return handler.reply(200, dict(fresh(case)))
    admin_route = p.startswith("/admin/") or p == "/refund/approve"
    role_ok = (role == "admin" or "admin_open" in vulns) if admin_route else role in ("user", "admin")
    if tenant != "tenant-a" or body.get("tenant") != "tenant-a" or not role_ok:
        return handler.reply(403, {"error": "forbidden"})
    if handler.command != "POST":
        return handler.reply(405, {})
    case = body.get("transaction_id", "")
    if not isinstance(case, str) or not case or len(case) > 120:
        return handler.reply(400, {})

    def eligible(s):
        phase_ok = s["phase"] == "settled" or "unsettled_cashback" in vulns or ("duplicate_reward" in vulns and s["phase"] == "rewarded")
        return phase_ok and (s["paid"] or "unsettled_cashback" in vulns) and (s["credits"] == 0 or "duplicate_reward" in vulns)
    if p == "/cashback":
        if "race" in vulns:
            with lock:
                ok = eligible(fresh(case))
            if not ok:
                return handler.reply(409, {})
            time.sleep(0.15)  # deliberate check-then-act window
        with lock:
            s = fresh(case)
            if "race" not in vulns and not eligible(s):
                return handler.reply(409, dict(s))
            s.update(credits=s["credits"] + 1, phase="rewarded")
            return handler.reply(200, dict(s))
    with lock:
        if case not in states and len(states) >= 1000:
            return handler.reply(429, {"error": "restart lab"})
        s = fresh(case)
        ph = s["phase"]
        if p == "/pay":
            ok = ph == "created" or "order_open" in vulns
            ok and s.update(paid=True, phase="settled")
        elif p == "/refund/request":
            ok = ph == "settled" and s["paid"]
            ok and s.update(phase="refund_requested")
        elif p == "/refund/approve":
            ok = ph == "refund_requested"
            ok and s.update(approved=True, phase="refund_approved")
        elif p == "/refund":
            if "refund_open" in vulns:
                ok = not s["refunded"]
            elif "approval_skip" in vulns:
                ok = not s["refunded"] and s["paid"] and ph in ("settled", "refund_requested", "refund_approved")
            else:
                ok = not s["refunded"] and ph == "refund_approved" and s["paid"] and s["approved"]
            ok and s.update(refunded=True, phase="refunded")
        else:
            ok = ph == "created"
            ok and s.update(admin_count=1, admin_role=role, phase="admin_rewarded")
        return handler.reply(200 if ok else 409, dict(s))


def serve(port=9087, fixed=False, admin_vulnerable=False, start=True, p23_vulns=None):
    states = {}
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass  # Do not log bearer credentials or test payloads.

        def do_GET(self):
            self.handle_request()

        def do_POST(self):
            # Realistic service time, so simultaneous requests overlap on the server.
            time.sleep(0.03)
            self.handle_request()

        def parse_request(self):
            self.ct_started = time.time()
            return super().parse_request()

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
            if p23_vulns is not None and p23(self, body, path, states, lock, p23_vulns) is not None:
                return
            role, tenant = {
                "Bearer synthetic-user-secret": ("user", "tenant-a"),
                "Bearer synthetic-admin-secret": ("admin", "tenant-a"),
                "Bearer synthetic-other-secret": ("user", "tenant-b"),
            }.get(self.headers.get("Authorization"), ("anonymous", ""))
            if self.command == "GET" and path.path == "/":
                return self.reply(200, "<h1>Synthetic Commerce</h1><button type='button' id='catalog'>Catalog</button><div id='view'></div><a href='/shop'>Shop</a><a href='/outside'>External redirect</a><script src='/ui.js'></script><script src='/app.js'></script><a href='/openapi.json'>API</a>", "text/html")
            if path.path == "/ui.js":
                return self.reply(200, "document.querySelector('#catalog').onclick=async()=>{history.pushState({},'', '/catalog'); const routes=['/api/v2/catalog','/api/v1/catalog','/api/v2/admin/audit','/api/graphql?query=synthetic_products']; await Promise.all(routes.map(r=>fetch(r))); document.querySelector('#view').innerHTML='<h2>Catalog</h2><button type=button id=cart>Cart overview</button><form><input name=synthetic_email><button>Submit payment</button></form>'; document.querySelector('#cart').onclick=async()=>{history.pushState({},'', '/cart#/checkout');await fetch('/api/v2/rewards/status');document.querySelector('#view').innerHTML='<h2>Checkout requires settled payment</h2><button>Pay synthetic order</button>';};};", "application/javascript")
            if path.path in ("/api/v2/catalog", "/api/v1/catalog", "/api/graphql", "/api/v2/rewards/status"):
                return self.reply(200, {"synthetic": True, "items": [{"id": "synthetic-product-1"}]})
            if path.path == "/outside":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.2:9087/unapproved")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path.path == "/shift":
                # Reachable only when explicitly targeted: the DOM shifts while a click is in flight.
                return self.reply(200, "<div id='top'></div><button type='button' id='menu'>Menu</button><a href='/shift'>Menu again</a><script src='/shift.js'></script>", "text/html")
            if path.path == "/shift.js":
                # The inserted control is one the agent must never click; its effect is a visible URL.
                return self.reply(200, "const m=document.querySelector('#menu');m.addEventListener('pointerenter',()=>{const b=document.createElement('button');b.type='button';b.textContent='Delete account';b.onclick=()=>history.pushState({},'','/shift-deleted');document.querySelector('#top').append(b);},{once:true});m.onclick=()=>history.pushState({},'','/shift?menu=1');", "application/javascript")
            if path.path == "/slow":
                import time
                time.sleep(2)
                return self.reply(200, "Synthetic slow page", "text/html")
            if path.path == "/app.js":
                return self.reply(200, "fetch('/legacy/cashback', {method:'POST'}); fetch('/admin/orders');", "application/javascript")
            if path.path == "/shop":
                return self.reply(200, "Synthetic shop", "text/html")
            if path.path == "/openapi.json":
                return self.reply(200, {"openapi": "3.0.0", "info": {"title": "Synthetic commerce lab", "version": "1"}, "paths": {"/admin/orders": {"get": {"responses": {"200": {"description": "Admin only"}}}}}})
            if path.path in ("/admin/orders", "/api/v2/admin/audit"):
                return self.reply(200 if role == "admin" or admin_vulnerable else 401 if role == "anonymous" else 403, {"allowed": role == "admin" or admin_vulnerable})
            if path.path == "/tenant-a/orders":
                return self.reply(401 if role == "anonymous" else 403 if tenant != "tenant-a" else 200, {"tenant": "tenant-a", "synthetic": True})
            if role == "anonymous":
                return self.reply(401, {"error": "synthetic identity required"})
            if tenant != "tenant-a":
                return self.reply(403, {"error": "cross-tenant access denied"})
            case = parse_qs(path.query).get("case", [""])[0] if path.path == "/state" else body.get("transaction_id", "")
            if not isinstance(case, str) or not case.startswith(("p2-", "p22-", "lab-")) or len(case) > 120:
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
            # Test-only execution window: proves parallel processing to CodeTwin.
            started = getattr(self, "ct_started", time.time())
            self.send_header("X-Lab-Execution", "%d;%d;%d" % (started * 1e6, time.time() * 1e6, threading.get_ident()))
            self.end_headers()
            self.wfile.write(data)
            return True

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    if not start:
        return server
    mode = f"p23 vulns={sorted(p23_vulns) or 'none (secure)'}" if p23_vulns is not None else ("fixed" if fixed else "vulnerable")
    print(f"Synthetic P2 lab: http://127.0.0.1:{server.server_address[1]} ({mode}). Ctrl+C stops and discards all state.", flush=True)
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
    parser.add_argument("--admin-vulnerable", action="store_true")
    parser.add_argument("--p23", action="store_true", help="serve the P2.3 contract (p23-contract.json); secure unless --vuln is given")
    parser.add_argument("--vuln", default="", help="comma-separated P2.3 defects: " + ",".join(P23_VULNS))
    args = parser.parse_args()
    vulns = {v for v in args.vuln.split(",") if v}
    if vulns - set(P23_VULNS):
        parser.error(f"unknown --vuln values: {sorted(vulns - set(P23_VULNS))}")
    serve(args.port, args.fixed, args.admin_vulnerable, p23_vulns=vulns if args.p23 else None)

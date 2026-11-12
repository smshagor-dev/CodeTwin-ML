"""Minimal decorator router mirroring the FastAPI/Flask `@app.post("/path")` style."""
import re


class Router:
    def __init__(self):
        self.routes = []

    def _add(self, method, path):
        pattern = re.compile("^" + re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", path) + "$")

        def register(handler):
            self.routes.append((method, pattern, handler))
            return handler

        return register

    def get(self, path):
        return self._add("GET", path)

    def post(self, path):
        return self._add("POST", path)

    def dispatch(self, method, path, ctx):
        for route_method, pattern, handler in self.routes:
            match = pattern.match(path)
            if match and route_method == method:
                ctx["params"] = match.groupdict()
                return handler(ctx)
        return 404, {"error": "not found"}

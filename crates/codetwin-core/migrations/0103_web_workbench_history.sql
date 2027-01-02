-- Opt-in, origin-only metadata for completed approved workbench requests.
-- No URL path/query, request payload, response body, header values, credential,
-- approval digest, or fingerprint is retained.
CREATE TABLE IF NOT EXISTS web_workbench_history (
    id TEXT PRIMARY KEY NOT NULL CHECK(
        length(id) = 36 AND substr(id, 1, 12) = 'web-request_'
        AND substr(id, 13) NOT GLOB '*[^0-9a-f]*'
    ),
    observed_ms INTEGER NOT NULL CHECK(observed_ms > 0),
    origin TEXT NOT NULL CHECK(
        length(origin) BETWEEN 9 AND 300 AND substr(origin, 1, 8) = 'https://'
        AND instr(substr(origin, 9), '/') = 0 AND instr(origin, '?') = 0
        AND instr(origin, '#') = 0 AND instr(origin, '@') = 0
    ),
    method TEXT NOT NULL CHECK(method IN ('GET', 'HEAD', 'OPTIONS')),
    profile TEXT NOT NULL CHECK(profile IN (
        'http', 'oidc_metadata', 'graphql_metadata', 'tls_1_2', 'tls_1_3', 'jwt_runtime'
    )),
    authenticated INTEGER NOT NULL CHECK(authenticated IN (0, 1)),
    http_status INTEGER NOT NULL CHECK(http_status BETWEEN 100 AND 599),
    elapsed_ms INTEGER NOT NULL CHECK(elapsed_ms >= 0),
    body_bytes INTEGER NOT NULL CHECK(body_bytes BETWEEN 0 AND 262144),
    truncated INTEGER NOT NULL CHECK(truncated IN (0, 1)),
    requests_used INTEGER NOT NULL CHECK(requests_used BETWEEN 1 AND 3),
    CHECK(profile = 'jwt_runtime' OR requests_used = 1)
);
CREATE INDEX IF NOT EXISTS idx_web_workbench_history_recent
    ON web_workbench_history(observed_ms DESC, id DESC);

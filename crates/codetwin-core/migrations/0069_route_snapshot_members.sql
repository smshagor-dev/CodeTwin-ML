-- Per-index-run route snapshot membership.
--
-- `source_routes` is a mutable, current-state table: a route row is upserted and
-- toggled active/inactive, and an UNCHANGED route keeps the run id of whenever
-- it was last written. That makes two things impossible from `source_routes`
-- alone: (a) counting the routes of an incremental rescan by run id (unchanged
-- routes would be missing), and (b) reconstructing a historical snapshot after
-- later edits deactivate or move routes.
--
-- This table records, for EVERY index run, the exact set of routes that belonged
-- to that run's source snapshot — including unchanged routes carried forward —
-- with denormalized identity so a historical snapshot is reconstructable even if
-- the live route row is later changed. A route absent here for a run was not in
-- that snapshot (e.g. deleted); it remains present in the runs where it existed.

CREATE TABLE route_snapshot_members (
    run_id              TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
    project_id          TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    -- The live route row this membership refers to. Not a foreign key: the
    -- membership must survive even if the live route row is later removed, so
    -- history is never lost.
    source_route_id     TEXT NOT NULL,
    file_id             TEXT NOT NULL,
    handler_file_id     TEXT,
    framework           TEXT NOT NULL DEFAULT '',
    http_method         TEXT NOT NULL,
    path_template       TEXT NOT NULL,
    handler_name        TEXT,
    source_content_hash TEXT NOT NULL,
    -- 'discovered' (new this run) | 'unchanged' (carried forward, same hash) |
    -- 'modified' (present before with a different hash). A route re-analyzed is
    -- never claimed where it was merely carried forward unchanged.
    membership          TEXT NOT NULL CHECK (membership IN ('discovered','unchanged','modified')),
    start_line          INTEGER NOT NULL,
    end_line            INTEGER NOT NULL,
    created_at          TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (run_id, source_route_id)
);

CREATE INDEX idx_route_snapshot_members_run
    ON route_snapshot_members (project_id, run_id);
CREATE INDEX idx_route_snapshot_members_route
    ON route_snapshot_members (source_route_id, created_at DESC);

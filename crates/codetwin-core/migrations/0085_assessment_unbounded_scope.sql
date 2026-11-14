-- Remove the project-wide assessment quotas (max 2000 files / 3600 seconds) so an
-- assessment can cover the entire indexed project. A value of 0 already means
-- "no quota" in the planner and the per-analyzer boundary check; only the schema
-- CHECKs blocked it. SQLite cannot drop a CHECK in place, so assessment_scopes is
-- recreated. defer_foreign_keys lets the dependent assessment_jobs foreign key
-- survive the table swap inside this migration's transaction (it re-validates at
-- commit, when the renamed table is in place with the same rows).
PRAGMA defer_foreign_keys = ON;

DROP TRIGGER IF EXISTS assessment_scope_immutable;

CREATE TABLE assessment_scopes_new (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 revision INTEGER NOT NULL CHECK(revision > 0),
 root_path TEXT NOT NULL,
 input_hash TEXT NOT NULL CHECK(length(input_hash)=64),
 file_count INTEGER NOT NULL CHECK(file_count >= 0),
 max_files INTEGER NOT NULL CHECK(max_files >= 0),
 budget_seconds INTEGER NOT NULL CHECK(budget_seconds >= 0),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(project_id,revision)
);

INSERT INTO assessment_scopes_new (project_id,revision,root_path,input_hash,file_count,max_files,budget_seconds,created_at)
SELECT project_id,revision,root_path,input_hash,file_count,max_files,budget_seconds,created_at FROM assessment_scopes;

DROP TABLE assessment_scopes;
ALTER TABLE assessment_scopes_new RENAME TO assessment_scopes;

CREATE TRIGGER assessment_scope_immutable BEFORE UPDATE ON assessment_scopes BEGIN SELECT RAISE(ABORT,'assessment scopes are immutable'); END;

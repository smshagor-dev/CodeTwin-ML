-- Restore the original project-wide assessment quotas.
PRAGMA defer_foreign_keys = ON;

DROP TRIGGER IF EXISTS assessment_scope_immutable;

CREATE TABLE assessment_scopes_old (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 revision INTEGER NOT NULL CHECK(revision > 0),
 root_path TEXT NOT NULL,
 input_hash TEXT NOT NULL CHECK(length(input_hash)=64),
 file_count INTEGER NOT NULL CHECK(file_count BETWEEN 1 AND 2000),
 max_files INTEGER NOT NULL CHECK(max_files BETWEEN 1 AND 2000),
 budget_seconds INTEGER NOT NULL CHECK(budget_seconds BETWEEN 1 AND 3600),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(project_id,revision)
);

INSERT INTO assessment_scopes_old (project_id,revision,root_path,input_hash,file_count,max_files,budget_seconds,created_at)
SELECT project_id,revision,root_path,input_hash,
       MIN(MAX(file_count,1),2000), MIN(MAX(max_files,1),2000), MIN(MAX(budget_seconds,1),3600), created_at
FROM assessment_scopes;

DROP TABLE assessment_scopes;
ALTER TABLE assessment_scopes_old RENAME TO assessment_scopes;

CREATE TRIGGER assessment_scope_immutable BEFORE UPDATE ON assessment_scopes BEGIN SELECT RAISE(ABORT,'assessment scopes are immutable'); END;

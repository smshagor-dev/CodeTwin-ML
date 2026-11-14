-- Remember, per project, the directory names the operator chose to skip at
-- import time (e.g. a Laravel `vendor`, or any heavy folder). Stored as a JSON
-- array of names. A later re-index / full rebuild reuses this selection without
-- re-prompting. Defaults to '[]' for existing projects (no behavior change).
ALTER TABLE projects ADD COLUMN excluded_dirs TEXT NOT NULL DEFAULT '[]';

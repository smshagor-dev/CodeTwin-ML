CREATE TABLE adversarial_remediations (
  session_id TEXT NOT NULL REFERENCES adversarial_sessions(id) ON DELETE CASCADE,
  patch_id TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('previewed','applied','verified','failed')),
  preview_sha256 TEXT NOT NULL CHECK(length(preview_sha256) = 64),
  proposal_json TEXT NOT NULL CHECK(json_valid(proposal_json)),
  approval_json TEXT CHECK(approval_json IS NULL OR json_valid(approval_json)),
  outcome_json TEXT CHECK(outcome_json IS NULL OR json_valid(outcome_json)),
  verdict TEXT CHECK(verdict IS NULL OR verdict IN ('fixed','not_fixed','inconclusive')),
  error TEXT,
  PRIMARY KEY (session_id, patch_id)
);
CREATE INDEX adversarial_remediations_recent ON adversarial_remediations(session_id, updated_ms DESC);

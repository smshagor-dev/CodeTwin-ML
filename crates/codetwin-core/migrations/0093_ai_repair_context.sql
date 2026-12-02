CREATE TABLE ai_repair_context_receipts (
    repair_id TEXT PRIMARY KEY REFERENCES ai_repair_lineage(repair_id) ON DELETE CASCADE,
    sources_json TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TRIGGER ai_repair_context_receipt_immutable
BEFORE UPDATE ON ai_repair_context_receipts
BEGIN
    SELECT RAISE(ABORT,'AI repair context receipt is immutable');
END;

-- Adaptive CPU performance mode. A single row holds the operator's chosen
-- scheduling mode for CPU-intensive scanning workloads. This is a new setting,
-- so existing installs have no row and fall back to the Balanced default at read
-- time; no prior user configuration is overwritten by this migration.
CREATE TABLE IF NOT EXISTS performance_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mode TEXT NOT NULL CHECK (mode IN ('eco', 'balanced', 'maximum')),
    updated_ms INTEGER NOT NULL
);

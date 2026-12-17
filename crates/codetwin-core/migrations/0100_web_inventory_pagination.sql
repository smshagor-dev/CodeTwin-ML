-- Keyset (id > cursor) scanning avoids OFFSET work and materializing
-- all endpoints in memory for very large, changing URL inventories.
-- This index complements the depth/status claim index used by workers.
CREATE INDEX IF NOT EXISTS idx_web_discovery_inventory_page
    ON web_discovery_items(scan_id,id);

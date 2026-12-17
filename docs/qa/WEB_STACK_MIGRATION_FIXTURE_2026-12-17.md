# Migration fixture execution

A local Python 3/SQLite 3.46.1 in-memory fixture reconstructed the actual v83 and five migration up/down pairs and verified all eleven Git blob identities. It exercised an existing queue, new anonymous browser source, finding/evidence insert counters, invalid method rejection, foreign key check, reverse rollback, surviving records, re-upgrade and integrity check. Initial re-upgrade revealed that existing finding/evidence counters reset to (0,0). The v99 backfill correction produced tested Git blob `18939dbaf1628e22edb484fb01876c0e2f03335a`; rerunning the fixture passed with (1,1).

Scope: isolated SQLite fixture with minimal dependent tables, not a full production v97 database upgrade, not the complete repository smoke script, and not Rust application or CI validation. No real user database was accessed.

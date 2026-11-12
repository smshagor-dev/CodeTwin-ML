CREATE TABLE payments (
  case_id TEXT PRIMARY KEY,
  tenant TEXT NOT NULL,
  status TEXT NOT NULL
);
CREATE TABLE wallets (
  case_id TEXT PRIMARY KEY,
  tenant TEXT NOT NULL,
  credits INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE refunds (
  case_id TEXT PRIMARY KEY,
  tenant TEXT NOT NULL,
  status TEXT NOT NULL
);

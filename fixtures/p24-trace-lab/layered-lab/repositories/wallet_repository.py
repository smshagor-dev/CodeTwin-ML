import db


class WalletRepository:
    def open_wallet(self, tenant, case_id):
        db.connection().execute("INSERT OR IGNORE INTO wallets (case_id, tenant, credits) VALUES (?, ?, 0)", (case_id, tenant))

    def credit_reward(self, case_id, amount):
        db.connection().execute("UPDATE wallets SET credits = credits + ? WHERE case_id = ?", (amount, case_id))

    def credits(self, case_id):
        row = db.connection().execute("SELECT credits FROM wallets WHERE case_id = ?", (case_id,)).fetchone()
        return row[0] if row else 0

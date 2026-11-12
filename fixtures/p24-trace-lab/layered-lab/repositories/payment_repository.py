import db


class PaymentRepository:
    def get_status(self, case_id):
        row = db.connection().execute("SELECT status FROM payments WHERE case_id = ?", (case_id,)).fetchone()
        return row[0] if row else None

    def record_settlement(self, tenant, case_id):
        db.connection().execute("INSERT INTO payments (case_id, tenant, status) VALUES (?, ?, 'settled')", (case_id, tenant))

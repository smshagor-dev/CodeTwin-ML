import db


class RefundRepository:
    def mark_approved(self, tenant, refund_id):
        db.connection().execute("INSERT OR REPLACE INTO refunds (case_id, tenant, status) VALUES (?, ?, 'approved')", (refund_id, tenant))

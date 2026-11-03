from repositories.refund_repository import RefundRepository


class RefundService:
    def __init__(self, repository: RefundRepository):
        self.repository = repository

    def approve(self, tenant, refund_id):
        self.repository.mark_approved(tenant, refund_id)
        return 200, {"refund": refund_id, "status": "approved"}

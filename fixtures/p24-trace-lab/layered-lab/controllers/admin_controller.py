from repositories.refund_repository import RefundRepository
from services.refund_service import RefundService


class AdminController:
    def __init__(self, refunds: RefundService):
        self.refunds = refunds

    def approve_refund(self, ctx):
        # Deliberate defect: the caller's role is never checked before a privileged write.
        return self.refunds.approve(ctx["tenant"], ctx["params"]["refund_id"])


admin_controller = AdminController(RefundService(RefundRepository()))

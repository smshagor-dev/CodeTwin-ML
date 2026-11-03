from repositories.payment_repository import PaymentRepository
from repositories.wallet_repository import WalletRepository
from services.cashback_service import CashbackService


class CashbackController:
    def __init__(self, service: CashbackService):
        self.service = service

    def pay(self, ctx):
        if ctx["body"].get("tenant") != ctx["tenant"] or not ctx["case"]:
            return 403, {"error": "forbidden"}
        return self.service.settle_payment(ctx["tenant"], ctx["case"])

    def claim(self, ctx):
        if ctx["body"].get("tenant") != ctx["tenant"] or not ctx["case"]:
            return 403, {"error": "forbidden"}
        return self.service.process_claim(ctx["tenant"], ctx["case"])

    def state(self, ctx):
        return 200, self.service.snapshot(ctx["case"])


cashback_controller = CashbackController(CashbackService(PaymentRepository(), WalletRepository()))

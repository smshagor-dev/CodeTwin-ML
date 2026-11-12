from repositories.payment_repository import PaymentRepository
from repositories.wallet_repository import WalletRepository


class CashbackService:
    def __init__(self, payments: PaymentRepository, wallets: WalletRepository):
        self.payments = payments
        self.wallets = wallets

    def settle_payment(self, tenant, case_id):
        self.wallets.open_wallet(tenant, case_id)
        if self.payments.get_status(case_id) is not None:
            return 409, self.snapshot(case_id)
        self.payments.record_settlement(tenant, case_id)
        return 200, self.snapshot(case_id)

    def process_claim(self, tenant, case_id):
        self.wallets.open_wallet(tenant, case_id)
        # Deliberate defect: credits without a settled payment and without a prior-credit guard.
        self.wallets.credit_reward(case_id, 1)
        return 200, self.snapshot(case_id)

    def snapshot(self, case_id):
        settled = self.payments.get_status(case_id) == "settled"
        credits = self.wallets.credits(case_id)
        phase = "rewarded" if credits else ("settled" if settled else "created")
        return {"phase": phase, "paid": settled, "credits": credits}

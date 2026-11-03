"""The project's own regression tests, run after a patch is applied."""
import unittest

from controllers.cashback_controller import cashback_controller


def ctx(case, tenant="tenant-a"):
    return {"tenant": tenant, "case": case, "body": {"tenant": tenant}, "role": "user", "params": {}}


class CashbackTest(unittest.TestCase):
    def test_paid_order_earns_one_cashback(self):
        c = ctx("test-paid")
        self.assertEqual(cashback_controller.pay(c)[0], 200)
        status, body = cashback_controller.claim(c)
        self.assertEqual(status, 200)
        self.assertEqual(body["credits"], 1)

    def test_payment_cannot_repeat(self):
        c = ctx("test-repeat")
        cashback_controller.pay(c)
        self.assertEqual(cashback_controller.pay(c)[0], 409)


if __name__ == "__main__":
    unittest.main()

"""The project's own regression tests, run after a patch is applied."""
import unittest

import logic


class LogicTest(unittest.TestCase):
    def test_paid_order_earns_one_cashback(self):
        s = logic.new_state()
        self.assertEqual(logic.pay(s), 200)
        self.assertEqual(logic.cashback(s), 200)
        self.assertEqual(s["credits"], 1)
        self.assertEqual(s["phase"], "rewarded")

    def test_payment_cannot_repeat(self):
        s = logic.new_state()
        logic.pay(s)
        self.assertEqual(logic.pay(s), 409)


if __name__ == "__main__":
    unittest.main()

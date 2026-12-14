import tempfile
import unittest
from pathlib import Path

from sales_engine import (
    SalesError, approve_manual, attach_receipt, create_order, create_plan,
    init_schema, list_orders, mark_fulfilled, mark_gateway_paid, reject_manual,
    upsert_customer,
)


class SalesEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "sales.sqlite")
        init_schema(self.db)
        self.customer = upsert_customer(self.db, "991122", "sample_user", "Sample")
        self.plan = create_plan(self.db, "30 days / 10 GB", 30, 10 * 1024**3, 500000)

    def tearDown(self):
        self.tmp.cleanup()

    def test_manual_receipt_requires_admin_approval(self):
        order = create_order(self.db, self.customer["id"], self.plan["id"], "card_transfer")
        self.assertEqual(order["status"], "pending")
        with self.assertRaises(SalesError):
            approve_manual(self.db, order["id"])
        attach_receipt(self.db, order["id"], "/private/receipt.png", "a" * 64)
        paid = approve_manual(self.db, order["id"])
        self.assertEqual(paid["status"], "review")
        result = mark_fulfilled(self.db, order["id"], "mx123")
        self.assertEqual(result["status"], "fulfilled")
        self.assertEqual(list_orders(self.db)[0]["status"], "fulfilled")

    def test_reject_manual_receipt(self):
        order = create_order(self.db, self.customer["id"], self.plan["id"], "card_transfer")
        attach_receipt(self.db, order["id"], "/private/receipt.png", "b" * 64)
        self.assertEqual(reject_manual(self.db, order["id"])["status"], "rejected")

    def test_gateway_requires_verified_and_event_is_idempotent(self):
        order = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        with self.assertRaises(SalesError):
            mark_gateway_paid(self.db, order["id"], "provider", "event-1", False)
        result = mark_gateway_paid(self.db, order["id"], "provider", "event-1", True)
        self.assertEqual(result["status"], "paid")
        duplicate = mark_gateway_paid(self.db, order["id"], "provider", "event-1", True)
        self.assertTrue(duplicate["duplicate_event"])

    def test_event_cannot_be_reused_for_another_order(self):
        first = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        second = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        mark_gateway_paid(self.db, first["id"], "provider", "event-2", True)
        with self.assertRaises(SalesError):
            mark_gateway_paid(self.db, second["id"], "provider", "event-2", True)


if __name__ == "__main__":
    unittest.main()

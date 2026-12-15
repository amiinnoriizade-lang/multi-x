import tempfile
import unittest
from pathlib import Path

import l2tp_engine
import sales_engine

from sales_engine import (
    SalesError, approve_manual, attach_receipt, create_order, create_plan,
    init_schema, list_orders, mark_fulfilled, mark_gateway_paid, reject_manual,
    upsert_customer, claim_fulfillment, release_fulfillment, set_plan_active,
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

    def test_plan_can_be_paused_and_reactivated_without_changing_existing_orders(self):
        order = create_order(self.db, self.customer["id"], self.plan["id"], "card_transfer")
        paused = set_plan_active(self.db, self.plan["id"], False)
        self.assertEqual(paused["active"], 0)
        self.assertFalse(any(p["id"] == self.plan["id"] for p in sales_engine.list_plans(self.db, active_only=True)))
        with self.assertRaises(SalesError):
            create_order(self.db, self.customer["id"], self.plan["id"], "card_transfer")
        self.assertEqual(sales_engine.get_order(self.db, order["id"])["status"], "pending")
        active = set_plan_active(self.db, self.plan["id"], True)
        self.assertEqual(active["active"], 1)
        self.assertTrue(any(p["id"] == self.plan["id"] for p in sales_engine.list_plans(self.db, active_only=True)))

    def test_manual_receipt_requires_admin_approval(self):
        order = create_order(self.db, self.customer["id"], self.plan["id"], "card_transfer")
        self.assertEqual(order["status"], "pending")
        with self.assertRaises(SalesError):
            approve_manual(self.db, order["id"])
        attach_receipt(self.db, order["id"], "/private/receipt.png", "a" * 64)
        paid = approve_manual(self.db, order["id"])
        self.assertEqual(paid["status"], "paid")
        claim_fulfillment(self.db, order["id"])
        result = mark_fulfilled(self.db, order["id"], "mx123")
        self.assertEqual(result["status"], "fulfilled")
        self.assertEqual(list_orders(self.db)[0]["status"], "fulfilled")

    def test_reject_manual_receipt(self):
        order = create_order(self.db, self.customer["id"], self.plan["id"], "card_transfer")
        attach_receipt(self.db, order["id"], "/private/receipt.png", "b" * 64)
        self.assertEqual(reject_manual(self.db, order["id"])["status"], "rejected")

    def test_customer_accounts_reports_delivery_and_online_status_without_password(self):
        l2tp_engine.init_schema(self.db)
        order = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        mark_gateway_paid(self.db, order["id"], "test", "customer-status-event", True)
        with sales_engine.connect(self.db) as conn:
            conn.execute("INSERT INTO vpn_accounts(username,password_hash,enabled,expires_at,quota_bytes,used_bytes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                ("mx-customer", "hash-never-returned", 1, 2000000000, 10_000_000, 2_000_000, 1, 1))
            conn.execute("INSERT INTO order_fulfillments(order_id,vpn_username,fulfilled_at) VALUES(?,?,?)",
                (order["id"], "mx-customer", 1))
            conn.execute("INSERT INTO vpn_sessions(username,iface,remote_ip,started_at) VALUES(?,?,?,?)",
                ("mx-customer", "ppp77", "198.51.100.7", 1))
        accounts = sales_engine.customer_accounts(self.db, self.customer["id"])
        self.assertEqual(len(accounts), 1)
        self.assertEqual(accounts[0]["username"], "mx-customer")
        self.assertEqual(accounts[0]["online_sessions"], 1)
        self.assertEqual(accounts[0]["remote_ips"], "198.51.100.7")
        self.assertNotIn("password_hash", accounts[0])

    def test_sales_summary_excludes_unapproved_receipts_from_revenue(self):
        manual = create_order(self.db, self.customer["id"], self.plan["id"], "card_transfer")
        attach_receipt(self.db, manual["id"], "/private/receipt.png", "d" * 64)
        gateway_order = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        from sales_engine import mark_gateway_paid, sales_summary
        mark_gateway_paid(self.db, gateway_order["id"], "test", "event-summary", True)
        summary = sales_summary(self.db)
        self.assertEqual(summary["orders_by_status"]["review"], 1)
        self.assertEqual(sum(x["amount_minor"] for x in summary["collected_revenue"]), 500000)
        self.assertEqual(summary["customers"], 1)

    def test_gateway_requires_verified_and_event_is_idempotent(self):
        order = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        with self.assertRaises(SalesError):
            mark_gateway_paid(self.db, order["id"], "provider", "event-1", False)
        result = mark_gateway_paid(self.db, order["id"], "provider", "event-1", True)
        self.assertEqual(result["status"], "paid")
        duplicate = mark_gateway_paid(self.db, order["id"], "provider", "event-1", True)
        self.assertTrue(duplicate["duplicate_event"])

    def test_fulfillment_claim_is_exclusive_until_released(self):
        order = create_order(self.db, self.customer["id"], self.plan["id"], "card_transfer")
        attach_receipt(self.db, order["id"], "/private/receipt.png", "c" * 64)
        with self.assertRaises(SalesError):
            claim_fulfillment(self.db, order["id"])
        approve_manual(self.db, order["id"])
        claim = claim_fulfillment(self.db, order["id"])
        self.assertEqual(claim["status"], "fulfilling")
        with self.assertRaises(SalesError):
            claim_fulfillment(self.db, order["id"])
        release_fulfillment(self.db, order["id"])
        retry = claim_fulfillment(self.db, order["id"])
        self.assertEqual(retry["id"], order["id"])
        self.assertEqual(retry["status"], "fulfilling")

    def test_stale_fulfillment_claim_can_be_recovered(self):
        order = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        with __import__("sales_engine").connect(self.db) as conn:
            conn.execute("UPDATE orders SET status='fulfilling',fulfillment_started_at=? WHERE id=?",
                         (1, order["id"]))
        recovered = claim_fulfillment(self.db, order["id"], stale_after=300)
        self.assertEqual(recovered["id"], order["id"])
        self.assertEqual(recovered["status"], "fulfilling")

    def test_event_cannot_be_reused_for_another_order(self):
        first = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        second = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        mark_gateway_paid(self.db, first["id"], "provider", "event-2", True)
        with self.assertRaises(SalesError):
            mark_gateway_paid(self.db, second["id"], "provider", "event-2", True)


if __name__ == "__main__":
    unittest.main()

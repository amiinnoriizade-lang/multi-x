import tempfile
import time
from unittest.mock import patch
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
        self.assertEqual(summary["manual_review_queue"], 1)
        self.assertEqual(summary["payment_review_decisions"], {})
        self.assertEqual(sum(x["amount_minor"] for x in summary["collected_revenue"]), 500000)
        self.assertEqual(len(summary["daily_collected_revenue_utc"]), 1)
        self.assertEqual(summary["daily_collected_revenue_utc"][0]["amount_minor"], 500000)
        self.assertEqual(summary["daily_collected_revenue_utc"][0]["currency"], "IRR")
        self.assertIsNotNone(sales_engine.get_order(self.db, gateway_order["id"])["paid_at"])
        self.assertEqual(summary["customers"], 1)

    def test_gateway_requires_verified_and_event_is_idempotent(self):
        order = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        with self.assertRaises(SalesError):
            mark_gateway_paid(self.db, order["id"], "provider", "event-1", False)
        result = mark_gateway_paid(self.db, order["id"], "provider", "event-1", True)
        self.assertEqual(result["status"], "paid")
        duplicate = mark_gateway_paid(self.db, order["id"], "provider", "event-1", True)
        self.assertTrue(duplicate["duplicate_event"])
        self.assertEqual(duplicate["status"], "paid")
        with self.assertRaises(SalesError):
            mark_gateway_paid(self.db, order["id"], "provider", "different-event", True)


    def test_gateway_reconciliation_reports_stale_and_inconsistent_orders(self):
        stale = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        sales_engine.save_gateway_authority(self.db, stale["id"], "authority-stale")
        paid_without_event = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        event_without_paid = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        now = int(time.time())
        with sales_engine.connect(self.db) as conn:
            conn.execute("UPDATE orders SET updated_at=? WHERE id=?", (now - 3600, stale["id"]))
            conn.execute("UPDATE orders SET status='paid',paid_at=?,updated_at=? WHERE id=?",
                         (now, now, paid_without_event["id"]))
            conn.execute("UPDATE orders SET status='failed',updated_at=? WHERE id=?",
                         (now, event_without_paid["id"]))
            conn.execute("""INSERT INTO payment_events(provider,event_id,order_id,received_at)
                VALUES('zarinpal','event-orphan',?,?)""", (event_without_paid["id"], now))
        report = sales_engine.sales_summary(self.db)["gateway_reconciliation"]
        self.assertEqual(report["stale_after_minutes"], 15)
        self.assertEqual(report["counts"]["stale_pending"], 1)
        self.assertEqual(report["counts"]["paid_without_event"], 1)
        self.assertEqual(report["counts"]["event_without_paid"], 1)
        issues = {row["order_id"]: row["issue"] for row in report["items"]}
        self.assertEqual(issues[stale["id"]], "stale_pending")
        self.assertEqual(issues[paid_without_event["id"]], "paid_without_event")
        self.assertEqual(issues[event_without_paid["id"]], "event_without_paid")

    def test_gateway_authority_cannot_be_replaced_after_assignment(self):
        order = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        first = sales_engine.save_gateway_authority(self.db, order["id"], "authority-one")
        self.assertEqual(first["authority"], "authority-one")
        duplicate = sales_engine.save_gateway_authority(self.db, order["id"], "authority-one")
        self.assertTrue(duplicate["duplicate"])
        with self.assertRaises(SalesError):
            sales_engine.save_gateway_authority(self.db, order["id"], "authority-two")
        self.assertEqual(sales_engine.get_order(self.db, order["id"])["gateway_authority"], "authority-one")

    def test_gateway_reference_cannot_be_reused_by_another_order(self):
        first = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        second = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        mark_gateway_paid(self.db, first["id"], "zarinpal", "authority-first", True, "ref-unique")
        with self.assertRaises(SalesError):
            mark_gateway_paid(self.db, second["id"], "zarinpal", "authority-second", True, "ref-unique")
        self.assertEqual(sales_engine.get_order(self.db, second["id"])["status"], "pending")
        with sales_engine.connect(self.db) as conn:
            count = conn.execute("SELECT COUNT(*) FROM payment_events WHERE order_id=?", (second["id"],)).fetchone()[0]
        self.assertEqual(count, 0)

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


    def test_customer_can_only_create_renewal_for_owned_existing_account(self):
        l2tp_engine.init_schema(self.db)
        original = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        mark_gateway_paid(self.db, original["id"], "test", "renew-owner-event", True)
        with sales_engine.connect(self.db) as conn:
            conn.execute("""INSERT INTO vpn_accounts(username,password_hash,enabled,expires_at,quota_bytes,used_bytes,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?)""",
                ("owned-vpn", "hash", 1, 2_000_000_000, 10_000_000, 5_000_000, 1, 1))
            conn.execute("INSERT INTO order_fulfillments(order_id,vpn_username,fulfilled_at) VALUES(?,?,?)",
                (original["id"], "owned-vpn", 1))
        renewal = create_order(self.db, self.customer["id"], self.plan["id"],
                               "card_transfer", renew_username="owned-vpn")
        self.assertEqual(renewal["renew_username"], "owned-vpn")
        other = upsert_customer(self.db, "991133", "other", "Other")
        with self.assertRaises(SalesError):
            create_order(self.db, other["id"], self.plan["id"],
                         "card_transfer", renew_username="owned-vpn")

    def test_renewal_fulfillment_keeps_original_account_link_and_persists_expiry(self):
        l2tp_engine.init_schema(self.db)
        original = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        mark_gateway_paid(self.db, original["id"], "test", "renew-expiry-event", True)
        old_expiry = int(__import__("time").time()) + 500
        with sales_engine.connect(self.db) as conn:
            conn.execute("""INSERT INTO vpn_accounts(username,password_hash,enabled,expires_at,quota_bytes,used_bytes,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?)""",
                ("renew-me", "hash", 1, old_expiry, 10_000_000, 5_000_000, 1, 1))
            conn.execute("INSERT INTO order_fulfillments(order_id,vpn_username,fulfilled_at) VALUES(?,?,?)",
                (original["id"], "renew-me", 1))
        renewal = create_order(self.db, self.customer["id"], self.plan["id"],
                               "gateway", renew_username="renew-me")
        mark_gateway_paid(self.db, renewal["id"], "test", "renew-paid-event", True)
        claim = claim_fulfillment(self.db, renewal["id"])
        expected_expiry = claim["fulfillment_expires_at"]
        self.assertGreaterEqual(expected_expiry, old_expiry + self.plan["duration_days"] * 86400)
        release_fulfillment(self.db, renewal["id"])
        retry = claim_fulfillment(self.db, renewal["id"])
        self.assertEqual(retry["fulfillment_expires_at"], expected_expiry)
        done = mark_fulfilled(self.db, renewal["id"], "renew-me")
        self.assertEqual(done["status"], "fulfilled")
        self.assertEqual(sales_engine.get_order(self.db, renewal["id"])["vpn_username"], "renew-me")
        with sales_engine.connect(self.db) as conn:
            links = conn.execute("SELECT COUNT(*) FROM order_fulfillments WHERE vpn_username=?",
                                 ("renew-me",)).fetchone()[0]
        self.assertEqual(links, 1)
        self.assertEqual(len(sales_engine.customer_accounts(self.db, self.customer["id"])), 1)

    def test_customer_order_history_includes_renewals_but_not_other_customers(self):
        l2tp_engine.init_schema(self.db)
        original = create_order(self.db, self.customer["id"], self.plan["id"], "gateway")
        mark_gateway_paid(self.db, original["id"], "test", "history-original", True)
        with sales_engine.connect(self.db) as conn:
            conn.execute("""INSERT INTO vpn_accounts(username,password_hash,enabled,expires_at,quota_bytes,used_bytes,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?)""",
                ("history-vpn", "never-return-this-hash", 1, 2000000000, 1000000, 100, 1, 1))
            conn.execute("INSERT INTO order_fulfillments(order_id,vpn_username,fulfilled_at) VALUES(?,?,?)",
                         (original["id"], "history-vpn", 1))
            conn.execute("UPDATE orders SET status='fulfilled',vpn_username=? WHERE id=?",
                         ("history-vpn", original["id"]))
        renewal = create_order(self.db, self.customer["id"], self.plan["id"],
                               "card_transfer", renew_username="history-vpn")
        attach_receipt(self.db, renewal["id"], "/private/history.png", "e" * 64)
        other = upsert_customer(self.db, "991144", "other-history", "Other")
        create_order(self.db, other["id"], self.plan["id"], "gateway")
        rows = sales_engine.customer_orders(self.db, self.customer["id"])
        self.assertEqual([x["id"] for x in rows], [renewal["id"], original["id"]])
        self.assertEqual(rows[0]["renew_username"], "history-vpn")
        self.assertEqual(rows[0]["status"], "review")
        self.assertIsNotNone(rows[0]["receipt_submitted_at"])
        self.assertEqual(rows[1]["vpn_username"], "history-vpn")
        self.assertNotIn("password_hash", rows[0])
        self.assertNotIn("stored_path", rows[0])
        self.assertEqual(len(sales_engine.customer_orders(self.db, self.customer["id"], 1)), 1)


    def test_receipt_path_is_confined_to_private_receipt_root(self):
        root = Path(self.tmp.name) / "receipts"
        root.mkdir()
        inside = root / "safe.png"
        inside.write_bytes(b"image")
        outside = Path(self.tmp.name) / "outside.png"
        outside.write_bytes(b"outside")
        order_inside = create_order(self.db, self.customer["id"], self.plan["id"], "card_transfer")
        order_outside = create_order(self.db, self.customer["id"], self.plan["id"], "card_transfer")
        with patch.dict("os.environ", {"MULTIX_RECEIPTS_DIR": str(root)}):
            attach_receipt(self.db, order_inside["id"], str(inside), "a" * 64)
            attach_receipt(self.db, order_outside["id"], str(outside), "b" * 64)
            self.assertEqual(sales_engine.get_receipt_path(self.db, order_inside["id"]), str(inside.resolve()))
            self.assertIsNone(sales_engine.get_receipt_path(self.db, order_outside["id"]))
            link = root / "linked.png"
            link.symlink_to(inside)
            order_link = create_order(self.db, self.customer["id"], self.plan["id"], "card_transfer")
            attach_receipt(self.db, order_link["id"], str(link), "c" * 64)
            self.assertIsNone(sales_engine.get_receipt_path(self.db, order_link["id"]))

    def test_manual_review_decisions_persist_reviewer_and_note(self):
        approved_order = create_order(
            self.db, self.customer["id"], self.plan["id"], "card_transfer")
        attach_receipt(self.db, approved_order["id"], "/private/approved.png", "1" * 64)
        approve_manual(self.db, approved_order["id"], reviewer="admin-web", note="رسید معتبر")
        approved = list_orders(self.db)[0]
        self.assertEqual(approved["review_decision"], "approved")
        self.assertEqual(approved["reviewed_by"], "admin-web")
        self.assertEqual(approved["review_note"], "رسید معتبر")
        self.assertIsNotNone(approved["reviewed_at"])
        approve_manual(self.db, approved_order["id"], reviewer="admin-retry")
        self.assertEqual(len([r for r in list_orders(self.db) if r["id"] == approved_order["id"]]), 1)
        rejected_order = create_order(
            self.db, self.customer["id"], self.plan["id"], "card_transfer")
        attach_receipt(self.db, rejected_order["id"], "/private/rejected.png", "2" * 64)
        reject_manual(self.db, rejected_order["id"], reviewer="123456", note="مبلغ مغایر است")
        rejected = next(r for r in list_orders(self.db) if r["id"] == rejected_order["id"])
        self.assertEqual(rejected["review_decision"], "rejected")
        self.assertEqual(rejected["reviewed_by"], "123456")
        self.assertEqual(rejected["review_note"], "مبلغ مغایر است")
        summary = sales_engine.sales_summary(self.db)
        self.assertEqual(summary["manual_review_queue"], 0)
        self.assertEqual(summary["payment_review_decisions"], {"approved": 1, "rejected": 1})

if __name__ == "__main__":
    unittest.main()

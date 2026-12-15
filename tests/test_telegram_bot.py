import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import l2tp_engine
import sales_engine
import telegram_bot


class FakeUser:
    def __init__(self, user_id):
        self.id = user_id
        self.username = "renew-user"
        self.full_name = "Renew User"


class FakeMessage:
    def __init__(self):
        self.text = None
        self.reply_markup = None

    async def reply_text(self, text, reply_markup=None):
        self.text = text
        self.reply_markup = reply_markup


class FakeQuery:
    def __init__(self, user_id, data):
        self.from_user = FakeUser(user_id)
        self.data = data
        self.edited_text = None
        self.reply_markup = None

    async def answer(self):
        return None

    async def edit_message_text(self, text, reply_markup=None):
        self.edited_text = text
        self.reply_markup = reply_markup


class FakeUpdate:
    def __init__(self, user_id):
        self.effective_user = FakeUser(user_id)
        self.message = FakeMessage()
        self.callback_query = None


class TelegramRenewalTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "renewal.sqlite")
        self.chap = str(Path(self.tmp.name) / "chap-secrets")
        Path(self.chap).write_text("# test\n")
        sales_engine.init_schema(self.db)
        l2tp_engine.init_schema(self.db)
        self.customer = sales_engine.upsert_customer(
            self.db, "701234", "renew-user", "Renew User")
        sales_engine.upsert_customer(
            self.db, "701235", "other-user", "Other User")
        self.plan = sales_engine.create_plan(
            self.db, "Renew 30 days", 30, 2 * 1024**3, 100000)
        original = sales_engine.create_order(
            self.db, self.customer["id"], self.plan["id"], "gateway")
        sales_engine.mark_gateway_paid(
            self.db, original["id"], "test", "telegram-original-paid", True)
        sales_engine.claim_fulfillment(self.db, original["id"])
        l2tp_engine.create_account(
            self.db, self.chap, "test-secret", "telegram-owned-vpn",
            int(time.time()) + 86400, 1024**3, "original-password")
        sales_engine.mark_fulfilled(
            self.db, original["id"], "telegram-owned-vpn")
        self.db_patch = patch.object(telegram_bot, "DB", self.db)
        self.db_patch.start()

    async def asyncTearDown(self):
        self.db_patch.stop()
        self.tmp.cleanup()

    async def test_renew_command_and_callbacks_select_only_customer_account(self):
        update = FakeUpdate(701234)
        context = type("Context", (), {"user_data": {}})()
        await telegram_bot.renew_accounts(update, context)
        self.assertIn("سرویسی", update.message.text)
        button = update.message.reply_markup.inline_keyboard[0][0]
        self.assertEqual(button.callback_data, "renewacct:1")

        query = FakeQuery(701234, button.callback_data)
        update.callback_query = query
        await telegram_bot.choose_renewal_account(update, context)
        self.assertEqual(context.user_data["renew_username"], "telegram-owned-vpn")
        self.assertIn("بسته تمدید", query.edited_text)
        renewal_button = query.reply_markup.inline_keyboard[0][0]
        self.assertEqual(renewal_button.callback_data, f"renewplan:{self.plan['id']}")

        plan_query = FakeQuery(701234, renewal_button.callback_data)
        update.callback_query = plan_query
        await telegram_bot.choose_renewal_plan(update, context)
        payment_button = plan_query.reply_markup.inline_keyboard[0][0]
        self.assertEqual(payment_button.callback_data, f"pay:card:{self.plan['id']}")

    async def test_customer_cannot_select_another_users_order_for_renewal(self):
        update = FakeUpdate(701235)
        context = type("Context", (), {"user_data": {}})()
        query = FakeQuery(701235, "renewacct:1")
        update.callback_query = query
        await telegram_bot.choose_renewal_account(update, context)
        self.assertIsNone(context.user_data.get("renew_username"))
        self.assertIn("متعلق", query.edited_text)



    async def test_admin_reject_command_requires_authorization_and_records_reason(self):
        order = sales_engine.create_order(
            self.db, self.customer["id"], self.plan["id"], "card_transfer")
        sales_engine.attach_receipt(
            self.db, order["id"], "/private/admin-reject.png", "d" * 64)
        denied = FakeUpdate(999999)
        with patch.object(telegram_bot, "ADMIN_IDS", {701234}):
            await telegram_bot.reject_order_command(
                denied, type("Context", (), {"args": [str(order["id"]), "unauthorized", "reason"]})())
            self.assertIn("دسترسی مدیر", denied.message.text)
            manager = FakeUpdate(701234)
            await telegram_bot.reject_order_command(
                manager, type("Context", (), {"args": [str(order["id"]), "مبلغ", "رسید", "مغایر", "است"]})())
        self.assertIn("رد شد", manager.message.text)
        row = next(x for x in sales_engine.list_orders(self.db) if x["id"] == order["id"])
        self.assertEqual(row["status"], "rejected")
        self.assertEqual(row["reviewed_by"], "701234")
        self.assertEqual(row["review_note"], "مبلغ رسید مغایر است")


    async def test_myorders_shows_customer_renewal_history(self):
        renewal = sales_engine.create_order(
            self.db, self.customer["id"], self.plan["id"], "card_transfer",
            renew_username="telegram-owned-vpn")
        sales_engine.attach_receipt(
            self.db, renewal["id"], "/private/telegram-receipt.png", "a" * 64)
        update = FakeUpdate(701234)
        context = type("Context", (), {"user_data": {}})()
        await telegram_bot.my_orders(update, context)
        self.assertIn(f"#{renewal['id']}", update.message.text)
        self.assertIn("تمدید telegram-owned-vpn", update.message.text)
        self.assertIn("در انتظار بررسی رسید", update.message.text)
        self.assertIn("کارت‌به‌کارت", update.message.text)
        self.assertIn("زمان پرداخت تأییدشده", update.message.text)
        self.assertNotIn("/private/", update.message.text)

if __name__ == "__main__":
    unittest.main()

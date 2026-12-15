import hashlib
from datetime import datetime
import logging
import os
import secrets
from pathlib import Path

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import Application, CallbackQueryHandler, CommandHandler, ContextTypes, MessageHandler, filters

import privileged_client
import l2tp_engine
import sales_engine
import gateway

logging.basicConfig(level=os.environ.get("MULTIX_BOT_LOG_LEVEL", "INFO"))
log = logging.getLogger("multi-x-bot")

TOKEN = os.environ.get("MULTIX_TELEGRAM_BOT_TOKEN", "")
DB = os.environ.get("MULTIX_DB", "/var/lib/multi-x/multix.sqlite3")
CHAP = os.environ.get("MULTIX_CHAP_SECRETS", "/etc/ppp/chap-secrets")
RECEIPTS = Path(os.environ.get("MULTIX_RECEIPTS_DIR", "/var/lib/multi-x/receipts"))
def card_details():
    with sales_engine.connect(DB) as conn:
        values = {r["key"]: r["value"] for r in conn.execute(
            "SELECT key,value FROM app_settings WHERE key IN ('card_number','card_holder','bank_name')")}
    return (values.get("card_number", os.environ.get("MULTIX_CARD_NUMBER", "")),
            values.get("card_holder", os.environ.get("MULTIX_CARD_HOLDER", "")),
            values.get("bank_name", os.environ.get("MULTIX_BANK_NAME", "")))
ADMIN_IDS = {int(x.strip()) for x in os.environ.get("MULTIX_TELEGRAM_ADMIN_IDS", "").split(",") if x.strip()}


def is_admin(user_id):
    return user_id in ADMIN_IDS


async def show_plans(update, context):
    plans = sales_engine.list_plans(DB, active_only=True)
    if not plans:
        await update.message.reply_text("فعلاً بسته فعالی برای فروش وجود ندارد.")
        return
    keyboard = []
    for plan in plans:
        quota = "نامحدود" if not plan["quota_bytes"] else f'{plan["quota_bytes"] / 1024**3:g} GB'
        label = f'{plan["name"]} | {plan["duration_days"]} روز | {quota} | {plan["price_minor"]:,} {plan["currency"]}'
        keyboard.append([InlineKeyboardButton(label[:60], callback_data=f'plan:{plan["id"]}')])
    await update.message.reply_text("بسته موردنظر را انتخاب کنید:", reply_markup=InlineKeyboardMarkup(keyboard))


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data.pop("renew_username", None)
    user = update.effective_user
    sales_engine.upsert_customer(DB, str(user.id), user.username, user.full_name or "")
    await update.message.reply_text("به فروشگاه MULTI-X خوش آمدید.")
    await show_plans(update, context)


async def renew_accounts(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_id = str(update.effective_user.id)
    with sales_engine.connect(DB) as conn:
        customer = conn.execute("SELECT id FROM customers WHERE telegram_id=?", (user_id,)).fetchone()
    if not customer:
        await update.message.reply_text("هنوز حسابی برای تمدید ندارید. ابتدا /start را بزنید.")
        return
    accounts = sales_engine.customer_accounts(DB, customer["id"])
    unique = {}
    for account in accounts:
        unique.setdefault(account["username"], account)
    if not unique:
        await update.message.reply_text("سرویس تحویل‌شده‌ای برای تمدید پیدا نشد.")
        return
    keyboard = []
    for account in unique.values():
        status = "فعال" if account["enabled"] else "غیرفعال"
        keyboard.append([InlineKeyboardButton(
            f'{account["username"]} · {status}',
            callback_data=f'renewacct:{account["order_id"]}')])
    await update.message.reply_text("سرویسی را که می‌خواهید تمدید کنید انتخاب کنید:",
                                    reply_markup=InlineKeyboardMarkup(keyboard))


async def choose_renewal_account(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    try:
        original_order_id = int(query.data.split(":", 1)[1])
        user_id = str(query.from_user.id)
        with sales_engine.connect(DB) as conn:
            customer = conn.execute("SELECT id FROM customers WHERE telegram_id=?", (user_id,)).fetchone()
        if not customer:
            raise sales_engine.SalesError("Customer not found")
        accounts = sales_engine.customer_accounts(DB, customer["id"])
        account = next((x for x in accounts if int(x["order_id"]) == original_order_id), None)
        if not account:
            raise sales_engine.SalesError("این سرویس متعلق به حساب شما نیست یا دیگر موجود نیست.")
        context.user_data["renew_username"] = account["username"]
        plans = sales_engine.list_plans(DB, active_only=True)
        if not plans:
            raise sales_engine.SalesError("فعلاً بسته فعالی برای فروش وجود ندارد.")
        keyboard = []
        for plan in plans:
            quota = "نامحدود" if not plan["quota_bytes"] else f'{plan["quota_bytes"] / 1024**3:g} GB'
            label = f'{plan["name"]} | {plan["duration_days"]} روز | {quota} | {plan["price_minor"]:,} {plan["currency"]}'
            keyboard.append([InlineKeyboardButton(label[:60], callback_data=f'renewplan:{plan["id"]}')])
        await query.edit_message_text(
            f'تمدید سرویس {account["username"]}\nبسته تمدید را انتخاب کنید:',
            reply_markup=InlineKeyboardMarkup(keyboard))
    except (ValueError, sales_engine.SalesError) as exc:
        await query.edit_message_text(f"امکان ادامه تمدید نیست: {str(exc)[:180]}")


async def choose_renewal_plan(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    if not context.user_data.get("renew_username"):
        await query.edit_message_text("ابتدا با دستور /renew سرویس را انتخاب کنید.")
        return
    try:
        plan_id = int(query.data.split(":", 1)[1])
        context.user_data["selected_plan"] = plan_id
        buttons = [[InlineKeyboardButton("کارت‌به‌کارت", callback_data=f"pay:card:{plan_id}")]]
        if os.environ.get("MULTIX_ZARINPAL_MERCHANT_ID"):
            buttons.append([InlineKeyboardButton("درگاه آنلاین", callback_data=f"pay:gateway:{plan_id}")])
        await query.edit_message_text(
            f'روش پرداخت برای تمدید {context.user_data["renew_username"]} را انتخاب کنید:',
            reply_markup=InlineKeyboardMarkup(buttons))
    except ValueError:
        await query.edit_message_text("بسته انتخاب‌شده معتبر نیست.")


async def choose_plan(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    plan_id = int(query.data.split(":", 1)[1])
    context.user_data["selected_plan"] = plan_id
    buttons = [[InlineKeyboardButton("کارت‌به‌کارت", callback_data=f"pay:card:{plan_id}")]]
    if os.environ.get("MULTIX_ZARINPAL_MERCHANT_ID"):
        buttons.append([InlineKeyboardButton("درگاه آنلاین", callback_data=f"pay:gateway:{plan_id}")])
    keyboard = InlineKeyboardMarkup(buttons)
    await query.edit_message_text("روش پرداخت را انتخاب کنید:", reply_markup=keyboard)


async def choose_payment(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    try:
        _, method, plan_text = query.data.split(":", 2)
        plan_id = int(plan_text)
        user = query.from_user
        customer = sales_engine.upsert_customer(DB, str(user.id), user.username, user.full_name or "")
        payment_method = "card_transfer" if method == "card" else "gateway"
        renew_username = context.user_data.get("renew_username")
        order = sales_engine.create_order(DB, customer["id"], plan_id, payment_method,
                                          renew_username=renew_username)
        context.user_data.pop("renew_username", None)
        if method == "card":
            context.user_data["pending_order"] = order["id"]
            card_number, card_holder, bank_name = card_details()
            details = (
                f'سفارش شماره {order["id"]} ثبت شد و در انتظار پرداخت است.\n'
                + (f'تمدید سرویس: {renew_username}\n' if renew_username else '')
                + f'مبلغ: {order["amount_minor"]:,} {order["currency"]}\n'
                + f'شماره کارت: {card_number or "هنوز توسط مدیر تنظیم نشده"}\n'
                + f'به نام: {card_holder or "—"}\n'
                + f'بانک: {bank_name or "—"}\n\n'
                + "پس از کارت‌به‌کارت، تصویر رسید را همین‌جا ارسال کنید."
            )
            await query.edit_message_text(details)
        else:
            merchant = os.environ.get("MULTIX_ZARINPAL_MERCHANT_ID", "")
            public_url = os.environ.get("MULTIX_PUBLIC_URL", "").rstrip("/")
            if not public_url.startswith("https://"):
                raise gateway.GatewayError("آدرس HTTPS پنل تنظیم نشده است")
            result = await gateway.start_zarinpal(DB, order["id"], merchant,
                public_url + "/api/payments/zarinpal/callback",
                sandbox=os.environ.get("MULTIX_ZARINPAL_SANDBOX", "0") == "1")
            keyboard = InlineKeyboardMarkup([[InlineKeyboardButton("پرداخت آنلاین", url=result["payment_url"])]])
            await query.edit_message_text(
                f'سفارش شماره {order["id"]} · مبلغ {order["amount_minor"]:,} {order["currency"]}\n'
                + (f'تمدید سرویس: {renew_username}\n' if renew_username else '')
                + "برای پرداخت به درگاه امن بروید:", reply_markup=keyboard)
    except (ValueError, sales_engine.SalesError, gateway.GatewayError) as exc:
        await query.edit_message_text(f"امکان ثبت سفارش نیست: {str(exc)[:180]}")


async def receive_receipt(update: Update, context: ContextTypes.DEFAULT_TYPE):
    order_id = context.user_data.get("pending_order")
    if not order_id:
        await update.message.reply_text("سفارشی در انتظار رسید ندارید. از /start بسته انتخاب کنید.")
        return
    photo = update.message.photo[-1]
    if photo.file_size and photo.file_size > 5 * 1024 * 1024:
        await update.message.reply_text("حجم رسید نباید بیشتر از ۵ مگابایت باشد.")
        return
    folder = RECEIPTS / str(order_id)
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(folder, 0o700)
    path = folder / (secrets.token_hex(16) + ".jpg")
    try:
        tg_file = await context.bot.get_file(photo.file_id)
        await tg_file.download_to_drive(custom_path=str(path))
        os.chmod(path, 0o600)
        raw = path.read_bytes()
        if not raw or len(raw) > 5 * 1024 * 1024:
            raise ValueError("Receipt image exceeds the 5 MB limit")
        if not raw.startswith(b"\xff\xd8\xff"):
            raise ValueError("Telegram image was not JPEG")
        digest = hashlib.sha256(raw).hexdigest()
        sales_engine.attach_receipt(DB, int(order_id), str(path), digest)
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        log.exception("receipt processing failed")
        await update.message.reply_text("دریافت رسید ناموفق بود. دوباره تصویر را ارسال کنید.")
        return
    context.user_data.pop("pending_order", None)
    await update.message.reply_text("رسید دریافت شد. سفارش پس از بررسی مدیر تأیید یا رد می‌شود.")
    for admin_id in ADMIN_IDS:
        try:
            keyboard = InlineKeyboardMarkup([[
                InlineKeyboardButton("تأیید و تحویل", callback_data=f"approve:{order_id}"),
                InlineKeyboardButton("رد رسید", callback_data=f"reject:{order_id}")
            ]])
            with path.open("rb") as photo_file:
                await context.bot.send_photo(chat_id=admin_id, photo=photo_file,
                    caption=f"رسید سفارش {order_id} · مشتری {update.effective_user.id}",
                    reply_markup=keyboard)
        except Exception:
            log.exception("could not notify admin %s", admin_id)


async def review_order(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    if not is_admin(query.from_user.id):
        await query.edit_message_caption(caption="دسترسی مدیر لازم است.")
        return
    action, order_text = query.data.split(":", 1)
    order_id = int(order_text)
    if action == "reject":
        await query.edit_message_caption(
            caption=f"برای رد سفارش {order_id} همراه با ثبت علت، این دستور را ارسال کنید:\n/reject_order {order_id} علت رد")
        return
    try:
        sales_engine.approve_manual(DB, order_id, reviewer=query.from_user.id)
        result = privileged_client.request("fulfill", order_id=order_id)
        with sales_engine.connect(DB) as conn:
            row = conn.execute("""SELECT cu.telegram_id FROM orders o
                JOIN customers cu ON cu.id=o.customer_id WHERE o.id=?""", (order_id,)).fetchone()
        if row and row["telegram_id"]:
            await context.bot.send_message(chat_id=int(row["telegram_id"]),
                text=f'پرداخت تأیید شد و سرویس شما آماده است.\nنام کاربری: {result["username"]}\nرمز عبور: {result["password"]}\nاین رمز را ذخیره کنید.')
        await query.edit_message_caption(caption=f"سفارش {order_id} تأیید و اکانت تحویل شد: {result['username']}")
    except Exception as exc:
        log.exception("fulfillment failed for order %s", order_id)
        await query.edit_message_caption(caption=f"تحویل ناموفق بود؛ پس از بررسی خطا دوباره تلاش کنید. {str(exc)[:180]}")



async def reject_order_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    if not is_admin(user.id):
        await update.message.reply_text("دسترسی مدیر لازم است.")
        return
    args = list(getattr(context, "args", []) or [])
    if len(args) < 2:
        await update.message.reply_text("روش استفاده:\n/reject_order شماره_سفارش علت_رد")
        return
    try:
        order_id = int(args[0])
        note = " ".join(args[1:]).strip()
        if not note:
            raise ValueError("علت رد را وارد کنید.")
        if len(note) > 500:
            raise ValueError("علت رد حداکثر ۵۰۰ نویسه است.")
        result = sales_engine.reject_manual(DB, order_id, reviewer=user.id, note=note)
        await update.message.reply_text(f"سفارش {order_id} رد شد. علت ثبت‌شده: {note}")
    except (ValueError, sales_engine.SalesError) as exc:
        await update.message.reply_text(f"رد سفارش انجام نشد: {str(exc)[:180]}")


async def my_orders(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_id = str(update.effective_user.id)
    with sales_engine.connect(DB) as conn:
        customer = conn.execute("SELECT id FROM customers WHERE telegram_id=?", (user_id,)).fetchone()
    if not customer:
        await update.message.reply_text("هنوز سفارشی ندارید.")
        return
    rows = sales_engine.customer_orders(DB, customer["id"], limit=20)
    if not rows:
        await update.message.reply_text("هنوز سفارشی ندارید.")
        return
    statuses = {
        "pending": "در انتظار پرداخت", "review": "در انتظار بررسی رسید",
        "paid": "پرداخت‌شده", "fulfilling": "در حال تحویل",
        "fulfilled": "تحویل‌شده", "rejected": "ردشده", "failed": "ناموفق",
    }
    methods = {"card_transfer": "کارت‌به‌کارت", "gateway": "درگاه آنلاین"}
    lines = ["تاریخچه سفارش‌ها و تمدیدهای شما:"]
    for row in rows:
        kind = f'تمدید {row["renew_username"]}' if row["renew_username"] else "سرویس جدید"
        service = row["vpn_username"] or row["renew_username"] or "هنوز تحویل نشده"
        created = datetime.fromtimestamp(row["created_at"]).strftime("%Y-%m-%d %H:%M")
        lines.extend([
            "",
            f'#{row["id"]} · {row["plan_name"]} · {kind}',
            f'وضعیت: {statuses.get(row["status"], row["status"])}',
            f'مبلغ: {row["amount_minor"]:,} {row["currency"]} · {methods.get(row["payment_method"], row["payment_method"])}',
            f'سرویس: {service}',
            f'ثبت سفارش: {created}',
            (f'زمان پرداخت تأییدشده: {datetime.fromtimestamp(row["paid_at"]).strftime("%Y-%m-%d %H:%M")}' if row.get("paid_at") else "زمان پرداخت تأیید نشده است."),
            ("رسید ارسال شده و منتظر بررسی مدیر است." if row["status"] == "review" else "")
        ])
    await update.message.reply_text("\n".join(line for line in lines if line))


async def my_account(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_id = str(update.effective_user.id)
    with sales_engine.connect(DB) as conn:
        customer = conn.execute("SELECT id FROM customers WHERE telegram_id=?", (user_id,)).fetchone()
    if not customer:
        await update.message.reply_text("حسابی برای شما ثبت نشده است. ابتدا /start را بزنید.")
        return
    try:
        accounts = sales_engine.customer_accounts(DB, customer["id"])
    except Exception:
        log.exception("could not load customer account status")
        await update.message.reply_text("فعلاً دریافت وضعیت سرویس ممکن نیست. کمی بعد دوباره تلاش کنید.")
        return
    if not accounts:
        await update.message.reply_text("هنوز سرویس تحویل‌شده‌ای برای شما ثبت نشده است.")
        return
    lines = ["وضعیت سرویس‌های شما:"]
    for account in accounts:
        online = int(account["online_sessions"]) > 0
        status = "فعال" if account["enabled"] else "غیرفعال"
        status += " · آنلاین" if online else " · آفلاین"
        expiry = ("بدون تاریخ انقضا" if account["expires_at"] is None else
                  datetime.fromtimestamp(account["expires_at"]).strftime("%Y-%m-%d %H:%M"))
        quota = ("نامحدود" if account["quota_bytes"] is None else
                 f'{account["used_bytes"] / 1024**3:.2f} / {account["quota_bytes"] / 1024**3:.2f} GB')
        lines.extend([
            "",
            f'سفارش #{account["order_id"]} · {account["username"]}',
            f"وضعیت: {status}",
            f"انقضا: {expiry}",
            f"مصرف: {quota}",
        ])
        if account["remote_ips"]:
            lines.append(f'IP اتصال: {account["remote_ips"]}')
    lines.append("\nبرای مشاهده سفارش‌ها: /myorders")
    await update.message.reply_text("\n".join(lines))


async def cancel(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data.pop("pending_order", None)
    await update.message.reply_text("ارسال رسید لغو شد. سفارش قبلی همچنان در وضعیت خودش باقی می‌ماند.")


def main():
    if not TOKEN or len(os.environ.get("MULTIX_SESSION_SECRET", "")) < 32:
        raise SystemExit("MULTIX_TELEGRAM_BOT_TOKEN and MULTIX_SESSION_SECRET are required")
    if not ADMIN_IDS:
        raise SystemExit("Set MULTIX_TELEGRAM_ADMIN_IDS to one or more numeric admin IDs")
    card_number, card_holder, _ = card_details()
    if not card_number or not card_holder:
        log.warning("Card transfer details are not configured; bot will display missing details.")
    sales_engine.init_schema(DB)
    l2tp_engine.init_schema(DB)
    app = Application.builder().token(TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("myorders", my_orders))
    app.add_handler(CommandHandler("reject_order", reject_order_command))
    app.add_handler(CommandHandler("myaccount", my_account))
    app.add_handler(CommandHandler("renew", renew_accounts))
    app.add_handler(CommandHandler("cancel", cancel))
    app.add_handler(CallbackQueryHandler(choose_plan, pattern=r"^plan:"))
    app.add_handler(CallbackQueryHandler(choose_renewal_account, pattern=r"^renewacct:"))
    app.add_handler(CallbackQueryHandler(choose_renewal_plan, pattern=r"^renewplan:"))
    app.add_handler(CallbackQueryHandler(choose_payment, pattern=r"^pay:"))
    app.add_handler(CallbackQueryHandler(review_order, pattern=r"^(approve|reject):"))
    app.add_handler(MessageHandler(filters.PHOTO, receive_receipt))
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()

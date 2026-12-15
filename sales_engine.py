import os
import sqlite3
import time
from pathlib import Path


class SalesError(Exception):
    pass


def connect(db_path):
    c = sqlite3.connect(db_path, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA busy_timeout=15000")
    return c


def init_schema(db_path):
    with connect(db_path) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS customers(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            telegram_id TEXT UNIQUE,
            telegram_username TEXT,
            display_name TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL
        )""")
        c.execute("""CREATE TABLE IF NOT EXISTS plans(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            duration_days INTEGER NOT NULL CHECK(duration_days BETWEEN 1 AND 3650),
            quota_bytes INTEGER,
            price_minor INTEGER NOT NULL CHECK(price_minor >= 0),
            currency TEXT NOT NULL DEFAULT 'IRR',
            active INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL
        )""")
        c.execute("""CREATE TABLE IF NOT EXISTS orders(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer_id INTEGER NOT NULL REFERENCES customers(id),
            plan_id INTEGER NOT NULL REFERENCES plans(id),
            status TEXT NOT NULL DEFAULT 'pending',
            payment_method TEXT NOT NULL,
            amount_minor INTEGER NOT NULL,
            currency TEXT NOT NULL,
            gateway_payment_id TEXT,
            vpn_username TEXT,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )""")
        c.execute("""CREATE TABLE IF NOT EXISTS payment_receipts(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL REFERENCES orders(id),
            stored_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            submitted_at INTEGER NOT NULL
        )""")
        c.execute("""CREATE TABLE IF NOT EXISTS payment_events(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            provider TEXT NOT NULL,
            event_id TEXT NOT NULL,
            order_id INTEGER NOT NULL REFERENCES orders(id),
            received_at INTEGER NOT NULL,
            UNIQUE(provider,event_id)
        )""")
        c.execute("""CREATE TABLE IF NOT EXISTS payment_reviews(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL REFERENCES orders(id),
            decision TEXT NOT NULL CHECK(decision IN ('approved','rejected')),
            reviewer TEXT,
            note TEXT NOT NULL DEFAULT '',
            reviewed_at INTEGER NOT NULL
        )""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_payment_reviews_order ON payment_reviews(order_id, id DESC)")
        c.execute("""CREATE TABLE IF NOT EXISTS order_fulfillments(
            order_id INTEGER PRIMARY KEY REFERENCES orders(id),
            vpn_username TEXT NOT NULL UNIQUE,
            fulfilled_at INTEGER NOT NULL
        )""")
        order_cols = {r["name"] for r in c.execute("PRAGMA table_info(orders)")}
        if "gateway_authority" not in order_cols:
            c.execute("ALTER TABLE orders ADD COLUMN gateway_authority TEXT")
        if "gateway_ref" not in order_cols:
            c.execute("ALTER TABLE orders ADD COLUMN gateway_ref TEXT")
        if "fulfillment_started_at" not in order_cols:
            c.execute("ALTER TABLE orders ADD COLUMN fulfillment_started_at INTEGER")
        if "renew_username" not in order_cols:
            c.execute("ALTER TABLE orders ADD COLUMN renew_username TEXT")
        if "fulfillment_expires_at" not in order_cols:
            c.execute("ALTER TABLE orders ADD COLUMN fulfillment_expires_at INTEGER")
        if "paid_at" not in order_cols:
            c.execute("ALTER TABLE orders ADD COLUMN paid_at INTEGER")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_gateway_authority ON orders(gateway_authority) WHERE gateway_authority IS NOT NULL")


def create_plan(db_path, name, duration_days, quota_bytes, price_minor, currency="IRR"):
    name = (name or "").strip()
    if not name or len(name) > 80:
        raise SalesError("Plan name is required and must be at most 80 characters")
    if not 1 <= int(duration_days) <= 3650:
        raise SalesError("Duration must be between 1 and 3650 days")
    if quota_bytes is not None and int(quota_bytes) <= 0:
        raise SalesError("Quota must be positive or unlimited")
    if int(price_minor) < 0:
        raise SalesError("Price cannot be negative")
    currency = (currency or "IRR").upper()
    if len(currency) != 3 or not currency.isalpha():
        raise SalesError("Currency must be a 3-letter code")
    now = int(time.time())
    with connect(db_path) as c:
        cur = c.execute("""INSERT INTO plans(name,duration_days,quota_bytes,price_minor,currency,created_at)
            VALUES(?,?,?,?,?,?)""",
            (name, int(duration_days), quota_bytes, int(price_minor), currency, now))
        return dict(c.execute("SELECT * FROM plans WHERE id=?", (cur.lastrowid,)).fetchone())


def list_plans(db_path, active_only=False):
    with connect(db_path) as c:
        sql = "SELECT * FROM plans" + (" WHERE active=1" if active_only else "") + " ORDER BY id DESC"
        return [dict(r) for r in c.execute(sql)]


def set_plan_active(db_path, plan_id, active):
    if not isinstance(active, bool):
        raise SalesError("Plan active state must be true or false")
    with connect(db_path) as c:
        cur = c.execute("UPDATE plans SET active=? WHERE id=?", (int(active), int(plan_id)))
        if cur.rowcount != 1:
            raise SalesError("Plan not found")
        row = c.execute("SELECT * FROM plans WHERE id=?", (int(plan_id),)).fetchone()
        return dict(row)


def upsert_customer(db_path, telegram_id=None, telegram_username=None, display_name=""):
    now = int(time.time())
    with connect(db_path) as c:
        if telegram_id is not None:
            c.execute("""INSERT INTO customers(telegram_id,telegram_username,display_name,created_at)
                VALUES(?,?,?,?) ON CONFLICT(telegram_id) DO UPDATE SET
                telegram_username=excluded.telegram_username,display_name=excluded.display_name""",
                (str(telegram_id), telegram_username, (display_name or "")[:120], now))
            row = c.execute("SELECT * FROM customers WHERE telegram_id=?", (str(telegram_id),)).fetchone()
        else:
            cur = c.execute("INSERT INTO customers(display_name,created_at) VALUES(?,?)",
                            ((display_name or "")[:120], now))
            row = c.execute("SELECT * FROM customers WHERE id=?", (cur.lastrowid,)).fetchone()
        return dict(row)


def create_order(db_path, customer_id, plan_id, payment_method, renew_username=None):
    if payment_method not in {"card_transfer", "gateway"}:
        raise SalesError("Unsupported payment method")
    now = int(time.time())
    with connect(db_path) as c:
        plan = c.execute("SELECT * FROM plans WHERE id=? AND active=1", (plan_id,)).fetchone()
        customer = c.execute("SELECT id FROM customers WHERE id=?", (customer_id,)).fetchone()
        if not plan or not customer:
            raise SalesError("Customer or active plan not found")
        if renew_username is not None:
            renew_username = str(renew_username)
            owned = c.execute("""SELECT 1 FROM order_fulfillments f
                JOIN orders o ON o.id=f.order_id
                JOIN vpn_accounts a ON a.username=f.vpn_username
                WHERE o.customer_id=? AND f.vpn_username=? LIMIT 1""",
                (customer_id, renew_username)).fetchone()
            if not owned:
                raise SalesError("VPN account does not belong to this customer")
        cur = c.execute("""INSERT INTO orders(customer_id,plan_id,status,payment_method,amount_minor,
            currency,renew_username,created_at,updated_at) VALUES(?,?,'pending',?,?,?,?,?,?)""",
            (customer_id, plan_id, payment_method, plan["price_minor"], plan["currency"],
             renew_username, now, now))
        return dict(c.execute("SELECT * FROM orders WHERE id=?", (cur.lastrowid,)).fetchone())


def attach_receipt(db_path, order_id, stored_path, sha256):
    with connect(db_path) as c:
        order = c.execute("SELECT status,payment_method FROM orders WHERE id=?", (order_id,)).fetchone()
        if not order or order["status"] != "pending" or order["payment_method"] != "card_transfer":
            raise SalesError("Order is not awaiting a card-transfer receipt")
        c.execute("INSERT INTO payment_receipts(order_id,stored_path,sha256,submitted_at) VALUES(?,?,?,?)",
                  (order_id, stored_path, sha256, int(time.time())))
        c.execute("UPDATE orders SET status='review',updated_at=? WHERE id=?", (int(time.time()), order_id))
    return {"order_id": order_id, "status": "review"}


def list_orders(db_path, limit=100):
    with connect(db_path) as c:
        rows = c.execute("""SELECT o.*,cu.display_name,cu.telegram_id,p.name AS plan_name,
            r.sha256 AS receipt_sha256,r.submitted_at AS receipt_submitted_at,
            pr.decision AS review_decision,pr.reviewer AS reviewed_by,
            pr.note AS review_note,pr.reviewed_at
            FROM orders o
            JOIN customers cu ON cu.id=o.customer_id JOIN plans p ON p.id=o.plan_id
            LEFT JOIN payment_receipts r ON r.id=(SELECT MAX(id) FROM payment_receipts WHERE order_id=o.id)
            LEFT JOIN payment_reviews pr ON pr.id=(SELECT MAX(id) FROM payment_reviews WHERE order_id=o.id)
            ORDER BY o.id DESC LIMIT ?""", (max(1, min(int(limit), 500)),)).fetchall()
        return [dict(r) for r in rows]


def approve_manual(db_path, order_id, reviewer=None, note=""):
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        order = c.execute("""SELECT o.*,p.duration_days,p.quota_bytes,cu.telegram_id
            FROM orders o JOIN plans p ON p.id=o.plan_id
            JOIN customers cu ON cu.id=o.customer_id WHERE o.id=?""", (order_id,)).fetchone()
        if not order or order["payment_method"] != "card_transfer" or order["status"] not in {"review", "paid"}:
            raise SalesError("Order is not awaiting manual approval or fulfillment retry")
        if not c.execute("SELECT 1 FROM payment_receipts WHERE order_id=?", (order_id,)).fetchone():
            raise SalesError("A receipt is required before approval")
        if order["status"] == "review":
            now = int(time.time())
            c.execute("UPDATE orders SET status='paid',paid_at=COALESCE(paid_at,?),updated_at=? WHERE id=?", (now, now, order_id))
            c.execute("""INSERT INTO payment_reviews(order_id,decision,reviewer,note,reviewed_at)
                VALUES(?,'approved',?,?,?)""",
                (order_id, None if reviewer is None else str(reviewer), str(note or "")[:500], now))
        approved = c.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
        return dict(approved)


def reject_manual(db_path, order_id, reviewer=None, note=""):
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        order = c.execute("SELECT status,payment_method FROM orders WHERE id=?", (order_id,)).fetchone()
        if not order or order["payment_method"] != "card_transfer" or order["status"] != "review":
            raise SalesError("Order is not awaiting manual review")
        now = int(time.time())
        c.execute("UPDATE orders SET status='rejected',updated_at=? WHERE id=?", (now, order_id))
        c.execute("""INSERT INTO payment_reviews(order_id,decision,reviewer,note,reviewed_at)
            VALUES(?,'rejected',?,?,?)""",
            (order_id, None if reviewer is None else str(reviewer), str(note or "")[:500], now))
    return {"order_id": order_id, "status": "rejected"}


def mark_gateway_paid(db_path, order_id, provider, event_id, verified, gateway_ref=None):
    if not verified:
        raise SalesError("Gateway payment has not been verified server-side")
    provider = str(provider or "").strip()
    event_id = str(event_id or "").strip()
    gateway_ref = None if gateway_ref is None else str(gateway_ref).strip()
    if not provider or len(provider) > 40 or not event_id or len(event_id) > 128:
        raise SalesError("Gateway provider and event ID are required and must be valid")
    if gateway_ref == "":
        gateway_ref = None
    if gateway_ref is not None and len(gateway_ref) > 128:
        raise SalesError("Gateway reference is too long")
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute("SELECT order_id FROM payment_events WHERE provider=? AND event_id=?",
                             (provider, event_id)).fetchone()
        if existing:
            if existing["order_id"] == order_id:
                current = c.execute("SELECT status FROM orders WHERE id=?", (order_id,)).fetchone()
                return {"order_id": order_id, "status": current["status"] if current else "unknown",
                        "duplicate_event": True}
            raise SalesError("Payment event was already used for another order")
        order = c.execute("SELECT status,payment_method FROM orders WHERE id=?", (order_id,)).fetchone()
        if not order or order["payment_method"] != "gateway" or order["status"] != "pending":
            raise SalesError("Order is not awaiting gateway payment")
        if gateway_ref and c.execute("SELECT 1 FROM orders WHERE gateway_ref=? AND id<>?",
                                     (gateway_ref, order_id)).fetchone():
            raise SalesError("Gateway reference was already used for another order")
        try:
            c.execute("INSERT INTO payment_events(provider,event_id,order_id,received_at) VALUES(?,?,?,?)",
                      (provider, event_id, order_id, int(time.time())))
            now = int(time.time())
            c.execute("""UPDATE orders SET status='paid',paid_at=?,gateway_payment_id=?,
                gateway_ref=?,updated_at=? WHERE id=? AND status='pending'""",
                (now, event_id, gateway_ref, now, order_id))
        except sqlite3.IntegrityError as exc:
            raise SalesError("Gateway event or reference was already processed") from exc
    return {"order_id": order_id, "status": "paid", "duplicate_event": False}


def claim_fulfillment(db_path, order_id, stale_after=300):
    """Atomically reserve one order for a single fulfillment worker."""
    now = int(time.time())
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("""SELECT o.*,p.duration_days,p.quota_bytes
            FROM orders o JOIN plans p ON p.id=o.plan_id WHERE o.id=?""",
            (order_id,)).fetchone()
        if not row:
            raise SalesError("Order not found")
        status = row["status"]
        if status == "fulfilled":
            raise SalesError("Order has already been fulfilled")
        if status == "paid":
            pass
        elif status == "fulfilling":
            started = row["fulfillment_started_at"] or 0
            if now - int(started) < max(1, int(stale_after)):
                raise SalesError("Order fulfillment is already in progress")
        else:
            raise SalesError("Order is not verified and ready for fulfillment")
        c.execute("""UPDATE orders SET status='fulfilling',
            fulfillment_started_at=?,updated_at=? WHERE id=?""",
            (now, now, order_id))
        if row["renew_username"] and row["fulfillment_expires_at"] is None:
            account = c.execute("SELECT expires_at FROM vpn_accounts WHERE username=?",
                                (row["renew_username"],)).fetchone()
            if not account:
                raise SalesError("Renewal VPN account no longer exists")
            base = max(now, int(account["expires_at"] or now))
            expiry = base + int(row["duration_days"]) * 86400
            c.execute("UPDATE orders SET fulfillment_expires_at=? WHERE id=?", (expiry, order_id))
        claimed = c.execute("""SELECT o.*,p.duration_days,p.quota_bytes
            FROM orders o JOIN plans p ON p.id=o.plan_id WHERE o.id=?""",
            (order_id,)).fetchone()
        return dict(claimed)


def release_fulfillment(db_path, order_id):
    """Return a failed fulfillment claim to paid so it can be retried."""
    with connect(db_path) as c:
        c.execute("""UPDATE orders SET status='paid',fulfillment_started_at=NULL,updated_at=?
            WHERE id=? AND status='fulfilling'""", (int(time.time()), order_id))


def mark_fulfilled(db_path, order_id, vpn_username):
    with connect(db_path) as c:
        order = c.execute("SELECT status FROM orders WHERE id=?", (order_id,)).fetchone()
        if not order or order["status"] not in {"fulfilling", "fulfilled"}:
            raise SalesError("Only paid orders can be fulfilled")
        existing = c.execute("SELECT vpn_username FROM order_fulfillments WHERE order_id=?", (order_id,)).fetchone()
        if existing:
            if existing["vpn_username"] != vpn_username:
                raise SalesError("Order is already fulfilled with a different account")
            return {"order_id": order_id, "status": "fulfilled", "vpn_username": vpn_username}
        order_row = c.execute("SELECT customer_id,renew_username FROM orders WHERE id=?", (order_id,)).fetchone()
        if order_row["renew_username"]:
            if order_row["renew_username"] != vpn_username:
                raise SalesError("Renewal fulfillment must keep the original VPN username")
            owned = c.execute("""SELECT 1 FROM order_fulfillments f
                JOIN orders original ON original.id=f.order_id
                WHERE original.customer_id=? AND f.vpn_username=? LIMIT 1""",
                (order_row["customer_id"], vpn_username)).fetchone()
            if not owned:
                raise SalesError("Renewal account ownership changed before fulfillment")
        else:
            c.execute("INSERT INTO order_fulfillments(order_id,vpn_username,fulfilled_at) VALUES(?,?,?)",
                      (order_id, vpn_username, int(time.time())))
        c.execute("""UPDATE orders SET status='fulfilled',vpn_username=?,
            fulfillment_started_at=NULL,updated_at=? WHERE id=?""",
                  (vpn_username, int(time.time()), order_id))
    return {"order_id": order_id, "status": "fulfilled", "vpn_username": vpn_username}

def get_receipt_path(db_path, order_id):
    """Return only a regular receipt file located beneath the configured receipt root."""
    raw_root = os.environ.get("MULTIX_RECEIPTS_DIR", "/var/lib/multi-x/receipts")
    root = Path(raw_root).resolve()
    with connect(db_path) as c:
        row = c.execute("SELECT stored_path FROM payment_receipts WHERE order_id=? ORDER BY id DESC LIMIT 1",
                        (order_id,)).fetchone()
    if not row:
        return None
    candidate = Path(row["stored_path"])
    try:
        # Reject symlinks before resolving; stored paths must remain inside the receipt vault.
        if candidate.is_symlink():
            return None
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
        if not resolved.is_file():
            return None
        return str(resolved)
    except (OSError, ValueError, RuntimeError):
        return None


def get_order(db_path, order_id):
    with connect(db_path) as c:
        row = c.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
        return dict(row) if row else None


def list_customers(db_path, limit=200):
    with connect(db_path) as c:
        rows = c.execute("SELECT * FROM customers ORDER BY id DESC LIMIT ?",
                         (max(1, min(int(limit), 500)),)).fetchall()
        return [dict(r) for r in rows]

def save_gateway_authority(db_path, order_id, authority):
    authority = str(authority or "").strip()
    if not authority or len(authority) > 128:
        raise SalesError("Gateway authority is invalid")
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        order = c.execute("SELECT status,payment_method,gateway_authority FROM orders WHERE id=?", (order_id,)).fetchone()
        if not order or order["status"] != "pending" or order["payment_method"] != "gateway":
            raise SalesError("Order is not awaiting gateway payment")
        if order["gateway_authority"]:
            if order["gateway_authority"] == authority:
                return {"order_id": order_id, "authority": authority, "duplicate": True}
            raise SalesError("A different gateway authority is already associated with this order")
        try:
            c.execute("UPDATE orders SET gateway_authority=?,updated_at=? WHERE id=? AND gateway_authority IS NULL",
                      (authority, int(time.time()), order_id))
        except sqlite3.IntegrityError as exc:
            raise SalesError("Gateway authority is already associated with another order") from exc
    return {"order_id": order_id, "authority": authority, "duplicate": False}


def get_order_by_authority(db_path, authority):
    with connect(db_path) as c:
        row = c.execute("SELECT * FROM orders WHERE gateway_authority=?", (authority,)).fetchone()
        return dict(row) if row else None


def mark_gateway_failed(db_path, order_id):
    with connect(db_path) as c:
        c.execute("""UPDATE orders SET status='failed',updated_at=?
            WHERE id=? AND payment_method='gateway' AND status='pending'""",
            (int(time.time()), order_id))
        row = c.execute("SELECT status FROM orders WHERE id=?", (order_id,)).fetchone()
        if not row:
            raise SalesError("Order not found")
        return {"order_id": order_id, "status": row["status"]}


def sales_summary(db_path):
    """Return verified revenue totals and daily UTC collections without mixing currencies."""
    now = int(time.time())
    cutoff = now - 30 * 86400
    reconciliation_cutoff = now - 15 * 60
    with connect(db_path) as c:
        status_rows = c.execute(
            "SELECT status,COUNT(*) AS orders_count FROM orders GROUP BY status"
        ).fetchall()
        revenue_rows = c.execute("""SELECT currency,payment_method,COUNT(*) AS orders_count,
            COALESCE(SUM(amount_minor),0) AS amount_minor
            FROM orders WHERE status IN ('paid','fulfilling','fulfilled')
            GROUP BY currency,payment_method ORDER BY currency,payment_method""").fetchall()
        customer_count = c.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
        plan_count = c.execute("SELECT COUNT(*) FROM plans WHERE active=1").fetchone()[0]
        review_queue = c.execute("""SELECT COUNT(*) FROM orders
            WHERE status='review' AND payment_method='card_transfer'""").fetchone()[0]
        review_rows = c.execute("""SELECT decision,COUNT(*) AS decisions_count
            FROM payment_reviews GROUP BY decision ORDER BY decision""").fetchall()
        daily_rows = c.execute("""SELECT strftime('%Y-%m-%d',COALESCE(paid_at,updated_at),'unixepoch') AS day_utc,
            currency,payment_method,COUNT(*) AS orders_count,
            COALESCE(SUM(amount_minor),0) AS amount_minor
            FROM orders
            WHERE status IN ('paid','fulfilling','fulfilled')
              AND COALESCE(paid_at,updated_at)>=?
            GROUP BY day_utc,currency,payment_method
            ORDER BY day_utc DESC,currency,payment_method""", (cutoff,)).fetchall()
        reconciliation_rows = c.execute("""SELECT o.id AS order_id,o.status,o.amount_minor,o.currency,
            o.created_at,o.updated_at,o.paid_at,
            CASE
              WHEN o.status='pending' AND o.gateway_authority IS NOT NULL AND o.updated_at<=?
                THEN 'stale_pending'
              WHEN o.status IN ('paid','fulfilling','fulfilled') AND NOT EXISTS(
                SELECT 1 FROM payment_events e WHERE e.order_id=o.id)
                THEN 'paid_without_event'
              WHEN o.status NOT IN ('paid','fulfilling','fulfilled') AND EXISTS(
                SELECT 1 FROM payment_events e WHERE e.order_id=o.id)
                THEN 'event_without_paid'
            END AS issue
            FROM orders o
            WHERE o.payment_method='gateway' AND (
              (o.status='pending' AND o.gateway_authority IS NOT NULL AND o.updated_at<=?)
              OR (o.status IN ('paid','fulfilling','fulfilled') AND NOT EXISTS(
                SELECT 1 FROM payment_events e WHERE e.order_id=o.id))
              OR (o.status NOT IN ('paid','fulfilling','fulfilled') AND EXISTS(
                SELECT 1 FROM payment_events e WHERE e.order_id=o.id))
            )
            ORDER BY o.updated_at ASC LIMIT 100""",
            (reconciliation_cutoff, reconciliation_cutoff)).fetchall()
        reconciliation_counts = c.execute("""SELECT issue,COUNT(*) AS issue_count FROM (
            SELECT CASE
              WHEN o.status='pending' AND o.gateway_authority IS NOT NULL AND o.updated_at<=?
                THEN 'stale_pending'
              WHEN o.status IN ('paid','fulfilling','fulfilled') AND NOT EXISTS(
                SELECT 1 FROM payment_events e WHERE e.order_id=o.id)
                THEN 'paid_without_event'
              WHEN o.status NOT IN ('paid','fulfilling','fulfilled') AND EXISTS(
                SELECT 1 FROM payment_events e WHERE e.order_id=o.id)
                THEN 'event_without_paid'
            END AS issue
            FROM orders o WHERE o.payment_method='gateway'
        ) WHERE issue IS NOT NULL GROUP BY issue""", (reconciliation_cutoff,)).fetchall()
    return {
        "orders_by_status": {r["status"]: int(r["orders_count"]) for r in status_rows},
        "collected_revenue": [dict(r) for r in revenue_rows],
        "customers": int(customer_count),
        "active_plans": int(plan_count),
        "manual_review_queue": int(review_queue),
        "payment_review_decisions": {r["decision"]: int(r["decisions_count"]) for r in review_rows},
        "daily_collected_revenue_utc": [dict(r) for r in daily_rows],
        "gateway_reconciliation": {
            "counts": {r["issue"]: int(r["issue_count"]) for r in reconciliation_counts},
            "items": [dict(r) for r in reconciliation_rows],
            "stale_after_minutes": 15,
        },
    }


def customer_accounts(db_path, customer_id):
    """List VPN accounts delivered to a customer, without exposing credentials."""
    with connect(db_path) as c:
        rows = c.execute("""SELECT a.username,a.enabled,a.expires_at,a.quota_bytes,a.used_bytes,
            o.id AS order_id,o.status AS order_status,
            (SELECT COUNT(*) FROM vpn_sessions s
             WHERE s.username=a.username AND s.ended_at IS NULL) AS online_sessions,
            (SELECT GROUP_CONCAT(s.remote_ip, ', ') FROM vpn_sessions s
             WHERE s.username=a.username AND s.ended_at IS NULL AND s.remote_ip IS NOT NULL) AS remote_ips
            FROM orders o
            JOIN order_fulfillments f ON f.order_id=o.id
            JOIN vpn_accounts a ON a.username=f.vpn_username
            WHERE o.customer_id=? ORDER BY o.id DESC""", (customer_id,)).fetchall()
    return [dict(r) for r in rows]


def customer_orders(db_path, customer_id, limit=20):
    """Return one customer's order and renewal history without payment secrets."""
    with connect(db_path) as c:
        customer = c.execute("SELECT id FROM customers WHERE id=?", (customer_id,)).fetchone()
        if not customer:
            raise SalesError("Customer not found")
        rows = c.execute("""SELECT o.id,o.status,o.payment_method,o.amount_minor,o.currency,
            o.created_at,o.updated_at,o.paid_at,o.renew_username,o.vpn_username,
            p.name AS plan_name,p.duration_days,p.quota_bytes,
            r.submitted_at AS receipt_submitted_at
            FROM orders o
            JOIN plans p ON p.id=o.plan_id
            LEFT JOIN payment_receipts r ON r.id=(
                SELECT MAX(id) FROM payment_receipts WHERE order_id=o.id)
            WHERE o.customer_id=?
            ORDER BY o.id DESC LIMIT ?""",
            (customer_id, max(1, min(int(limit), 100)))).fetchall()
    return [dict(row) for row in rows]

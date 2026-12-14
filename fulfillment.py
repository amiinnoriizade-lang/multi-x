import time

import l2tp_engine
import sales_engine


def fulfill_paid_order(db_path, chap_path, secret, order_id,
                      online_dir="/run/l2tp-online"):
    order = sales_engine.get_order(db_path, order_id)
    if not order:
        raise sales_engine.SalesError("Order not found")
    if order["status"] == "review" and order["payment_method"] == "card_transfer":
        details = sales_engine.approve_manual(db_path, order_id)
    elif order["status"] == "paid":
        with sales_engine.connect(db_path) as c:
            row = c.execute("""SELECT o.*,p.duration_days,p.quota_bytes FROM orders o
                JOIN plans p ON p.id=o.plan_id WHERE o.id=?""", (order_id,)).fetchone()
        details = dict(row)
    else:
        raise sales_engine.SalesError("Order is not verified and ready for fulfillment")
    username = order.get("vpn_username") or f"mx{order_id}"
    expires_at = int(time.time()) + int(details["duration_days"]) * 86400
    accounts = {x["username"]: x for x in l2tp_engine.list_accounts(db_path)}
    if username in accounts:
        # A previous attempt may have created the account but failed before the
        # order was marked fulfilled. Reconcile it to the purchased plan first.
        l2tp_engine.disconnect_user(online_dir, username)
        if accounts[username]["enabled"]:
            l2tp_engine.set_enabled(db_path, chap_path, secret, username, False)
        l2tp_engine.renew_account(db_path, username, expires_at=expires_at,
            quota_bytes=details["quota_bytes"] if details["quota_bytes"] is not None else 0,
            reset_usage=True)
        result = l2tp_engine.set_enabled(db_path, chap_path, secret, username, True)
        password = result["password"]
    else:
        credentials = l2tp_engine.create_account(db_path, chap_path, secret,
            username, expires_at, details["quota_bytes"])
        password = credentials["password"]
    sales_engine.mark_fulfilled(db_path, order_id, username)
    return {"order_id": order_id, "username": username, "password": password,
            "expires_at": expires_at, "quota_bytes": details["quota_bytes"]}

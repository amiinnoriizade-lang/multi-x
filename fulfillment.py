import time

import l2tp_engine
import sales_engine


def fulfill_paid_order(db_path, chap_path, secret, order_id,
                      online_dir="/run/l2tp-online"):
    details = sales_engine.claim_fulfillment(db_path, order_id)
    try:
        username = (details.get("renew_username") or details.get("vpn_username")
                    or f"mx{order_id}")
        expires_at = int(details.get("fulfillment_expires_at") or\n            (time.time() + int(details["duration_days"]) * 86400))
        accounts = {x["username"]: x for x in l2tp_engine.list_accounts(db_path)}
        if username in accounts:
            l2tp_engine.disconnect_user(online_dir, username)
            if accounts[username]["enabled"]:
                l2tp_engine.set_enabled(db_path, chap_path, secret, username, False)
            l2tp_engine.renew_account(
                db_path, username, expires_at=expires_at,
                quota_bytes=details["quota_bytes"] if details["quota_bytes"] is not None else 0,
                reset_usage=True)
            result = l2tp_engine.set_enabled(db_path, chap_path, secret, username, True)
            password = result["password"]
            if not password:
                raise RuntimeError("VPN account password could not be rotated during fulfillment")
        else:
            if details.get("renew_username"):
                raise sales_engine.SalesError("Renewal account no longer exists")
            credentials = l2tp_engine.create_account(
                db_path, chap_path, secret, username, expires_at, details["quota_bytes"])
            password = credentials["password"]
        sales_engine.mark_fulfilled(db_path, order_id, username)
        return {
            "order_id": order_id,
            "username": username,
            "password": password,
            "expires_at": expires_at,
            "quota_bytes": details["quota_bytes"],
            "renewal": bool(details.get("renew_username")),
        }
    except Exception:
        sales_engine.release_fulfillment(db_path, order_id)
        raise

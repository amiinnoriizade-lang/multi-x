import httpx

import sales_engine


class GatewayError(Exception):
    pass


def amount_in_rials(amount, currency):
    currency = (currency or "").upper()
    if currency == "IRR":
        result = int(amount)
    elif currency == "IRT":
        result = int(amount) * 10
    else:
        raise GatewayError("ZarinPal supports only IRR or IRT plan currencies")
    if result < 1000:
        raise GatewayError("ZarinPal minimum payment amount is 1,000 Rials")
    return result


async def start_zarinpal(db_path, order_id, merchant_id, callback_url, sandbox=False, client=None):
    if not merchant_id:
        raise GatewayError("ZarinPal merchant ID is not configured")
    order = sales_engine.get_order(db_path, order_id)
    if not order or order["payment_method"] != "gateway" or order["status"] != "pending":
        raise GatewayError("Order is not awaiting online payment")
    amount = amount_in_rials(order["amount_minor"], order["currency"])
    pay_host = "https://sandbox.zarinpal.com" if sandbox else "https://www.zarinpal.com"
    if order.get("gateway_authority"):
        return {"order_id": order_id, "authority": order["gateway_authority"],
                "payment_url": f"{pay_host}/pg/StartPay/{order['gateway_authority']}",
                "amount_rials": amount}
    endpoint = ("https://sandbox.zarinpal.com/pg/v4/payment/request.json" if sandbox
                else "https://api.zarinpal.com/pg/v4/payment/request.json")
    body = {
        "merchant_id": merchant_id,
        "amount": amount,
        "description": f"MULTI-X order {order_id}",
        "callback_url": callback_url,
        "metadata": {"order_id": str(order_id)},
    }
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(timeout=15.0)
    try:
        response = await client.post(endpoint, json=body, headers={"Accept": "application/json"})
        response.raise_for_status()
        payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise GatewayError("Could not create ZarinPal payment session") from exc
    finally:
        if owns_client:
            await client.aclose()
    data = payload.get("data") or {}
    if data.get("code") != 100 or not data.get("authority"):
        errors = payload.get("errors") or {}
        raise GatewayError(f"ZarinPal rejected payment request (code {errors.get('code', data.get('code', 'unknown'))})")
    authority = str(data["authority"])
    sales_engine.save_gateway_authority(db_path, order_id, authority)
    return {"order_id": order_id, "authority": authority,
            "payment_url": f"{pay_host}/pg/StartPay/{authority}", "amount_rials": amount}


async def verify_zarinpal(db_path, authority, merchant_id, sandbox=False, client=None):
    if not merchant_id:
        raise GatewayError("ZarinPal merchant ID is not configured")
    order = sales_engine.get_order_by_authority(db_path, authority)
    if not order:
        raise GatewayError("Unknown payment authority")
    if order["status"] in {"paid", "fulfilling", "fulfilled"}:
        return {"order_id": order["id"], "verified": True, "already_processed": True,
                "gateway_ref": order.get("gateway_ref")}
    if order["status"] != "pending" or order["payment_method"] != "gateway":
        raise GatewayError("Order is not eligible for payment verification")
    amount = amount_in_rials(order["amount_minor"], order["currency"])
    endpoint = ("https://sandbox.zarinpal.com/pg/v4/payment/verify.json" if sandbox
                else "https://api.zarinpal.com/pg/v4/payment/verify.json")
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(timeout=15.0)
    try:
        response = await client.post(endpoint, json={
            "merchant_id": merchant_id, "amount": amount, "authority": authority
        }, headers={"Accept": "application/json"})
        response.raise_for_status()
        payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise GatewayError("Could not verify ZarinPal payment") from exc
    finally:
        if owns_client:
            await client.aclose()
    data = payload.get("data") or {}
    if data.get("code") not in {100, 101}:
        errors = payload.get("errors") or {}
        raise GatewayError(f"ZarinPal verification failed (code {errors.get('code', data.get('code', 'unknown'))})")
    ref = str(data.get("ref_id", "")) or None
    result = sales_engine.mark_gateway_paid(db_path, order["id"], "zarinpal", authority, True, ref)
    return {"order_id": order["id"], "verified": True, "already_processed": result["duplicate_event"],
            "gateway_ref": ref}

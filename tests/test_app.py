import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, AsyncMock
import l2tp_engine
import openvpn_engine
import fulfillment
import sales_engine

_TMP = tempfile.TemporaryDirectory()
os.environ["MULTIX_SESSION_SECRET"] = "test-secret-" + ("x" * 48)
os.environ["MULTIX_DB"] = str(Path(_TMP.name) / "test.sqlite3")
os.environ["MULTIX_OPENVPN_DB"] = str(Path(_TMP.name) / "openvpn" / "openvpn.sqlite3")
os.environ["MULTIX_COOKIE_SECURE"] = "0"
os.environ["MULTIX_ADMIN_USER"] = "admin"
os.environ["MULTIX_ADMIN_PASSWORD"] = "initial-password-123"
os.environ["MULTIX_CHAP_SECRETS"] = str(Path(_TMP.name) / "chap-secrets")
os.environ["MULTIX_ONLINE_DIR"] = str(Path(_TMP.name) / "online")
os.environ["MULTIX_RECEIPTS_DIR"] = str(Path(_TMP.name) / "receipts")
Path(os.environ["MULTIX_CHAP_SECRETS"]).write_text("# test CHAP file\\n")
Path(os.environ["MULTIX_ONLINE_DIR"]).mkdir()

from fastapi.testclient import TestClient
import app


class PanelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app.app)
        with cls.client:
            pass

    def setUp(self):
        self.client.cookies.clear()
        # Each test gets an isolated login-rate-limit window.
        with app.db() as conn:
            conn.execute("DELETE FROM login_attempts")
        response = self.client.post("/api/auth/login", json={
            "username": "admin", "password": "initial-password-123"
        })
        self.assertEqual(response.status_code, 200, response.text)
        self.csrf = response.json()["csrf_token"]

    def headers(self):
        return {"X-CSRF-Token": self.csrf}

    def fake_engine(self, action, **args):
        chap = os.environ["MULTIX_CHAP_SECRETS"]
        if action == "create":
            return l2tp_engine.create_account(app.DB_PATH, chap, app.SECRET,
                args["username"], args.get("expires_at"), args.get("quota_bytes"), args.get("password"))
        if action == "enabled":
            result = l2tp_engine.set_enabled(app.DB_PATH, chap, app.SECRET,
                args["username"], args["enabled"])
            return {"password": result["password"], "disconnected_interfaces": []}
        if action == "delete":
            return l2tp_engine.delete_account(app.DB_PATH, chap, args["username"])
        if action == "fulfill":
            return fulfillment.fulfill_paid_order(app.DB_PATH, chap, app.SECRET, args["order_id"])
        raise AssertionError(action)

    def test_inline_dashboard_javascript_has_valid_syntax(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js is unavailable")
        scripts = re.findall(r"<script>(.*?)</script>", app.PAGE, re.DOTALL)
        self.assertTrue(scripts)
        path = Path(_TMP.name) / "dashboard-inline.js"
        path.write_text(scripts[-1], encoding="utf-8")
        checked = subprocess.run([node, "--check", str(path)], capture_output=True, text=True)
        self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_account_list_renders_live_session_details(self):
        self.assertIn("نشست‌های فعال", app.PAGE)
        self.assertIn("s.remote_ip", app.PAGE)
        self.assertIn("s.iface", app.PAGE)

    def test_paid_orders_show_fulfillment_retry_action(self):
        self.assertIn("o.status==='paid'", app.PAGE)
        self.assertIn("تلاش مجدد برای تحویل", app.PAGE)

    def test_successful_logins_do_not_trigger_failed_login_lockout(self):
        identity = "198.51.100.77:admin"
        for _ in range(12):
            app.record_login(identity, True)
        app.check_login_limit(identity)
        for _ in range(10):
            app.record_login(identity, False)
        with self.assertRaises(Exception) as caught:
            app.check_login_limit(identity)
        self.assertEqual(getattr(caught.exception, "status_code", None), 429)

    def test_dashboard_aggregates_l2tp_and_openvpn_accounts_and_traffic(self):
        with app.db() as conn:
            conn.execute("DELETE FROM vpn_sessions")
            conn.execute("DELETE FROM vpn_accounts")
        with openvpn_engine.connect(app.OPENVPN_DB_PATH) as conn:
            conn.execute("DELETE FROM openvpn_sessions")
            conn.execute("DELETE FROM openvpn_accounts")
        l2tp_engine.create_account(
            app.DB_PATH, os.environ["MULTIX_CHAP_SECRETS"], app.SECRET,
            "dashboard-l2tp", None, None, "l2tp-password"
        )
        openvpn_engine.create_account(
            app.OPENVPN_DB_PATH, "dashboard-openvpn", "openvpn-password"
        )
        with app.db() as conn:
            conn.execute("UPDATE vpn_accounts SET used_bytes=12345 WHERE username='dashboard-l2tp'")
        with openvpn_engine.connect(app.OPENVPN_DB_PATH) as conn:
            conn.execute("UPDATE openvpn_accounts SET used_bytes=67890 WHERE username='dashboard-openvpn'")
        response = self.client.get("/api/dashboard")
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["accounts_total"], 2)
        self.assertEqual(payload["traffic_bytes"], 80235)
        self.assertEqual(payload["stage"], "l2tp-openvpn-accounting")

    def test_dashboard_metrics_returns_real_host_data_and_persists_samples(self):
        first = self.client.get("/api/dashboard/metrics")
        self.assertEqual(first.status_code, 200, first.text)
        payload = first.json()
        self.assertIn("hostname", payload["server"])
        self.assertIn("memory_total", payload["server"])
        self.assertIn("disk_total", payload["server"])
        self.assertIn("uptime_seconds", payload["server"])
        self.assertIsInstance(payload["samples"], list)
        self.assertGreaterEqual(len(payload["samples"]), 1)
        second = self.client.get("/api/dashboard/metrics")
        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual(len(second.json()["samples"]), len(payload["samples"]))

    def test_health_and_login_session(self):
        self.assertEqual(self.client.get("/health").json()["status"], "ok")
        me = self.client.get("/api/auth/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["username"], "admin")
        self.assertTrue(me.json()["csrf_token"])

    def test_settings_require_csrf_and_persist(self):
        denied = self.client.put("/api/settings", json={"panel_title": "X"})
        self.assertEqual(denied.status_code, 403)
        saved = self.client.put("/api/settings", headers=self.headers(), json={
            "panel_title": "MULTI-X Test", "support_contact": "@support",
            "timezone": "Asia/Tehran"
        })
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual(self.client.get("/api/settings").json()["panel_title"], "MULTI-X Test")

    def test_password_change(self):
        response = self.client.post("/api/auth/password", headers=self.headers(), json={
            "current_password": "initial-password-123",
            "new_password": "a-new-password-456"
        })
        self.assertEqual(response.status_code, 200, response.text)
        self.client.post("/api/auth/logout", headers=self.headers())
        login = self.client.post("/api/auth/login", json={
            "username": "admin", "password": "a-new-password-456"
        })
        self.assertEqual(login.status_code, 200, login.text)
        token = login.json()["csrf_token"]
        restore = self.client.post("/api/auth/password", headers={"X-CSRF-Token": token}, json={
            "current_password": "a-new-password-456",
            "new_password": "initial-password-123"
        })
        self.assertEqual(restore.status_code, 200, restore.text)

    def test_openvpn_account_api_lifecycle(self):
        created = self.client.post("/api/openvpn/accounts", headers=self.headers(), json={
            "username": "openvpn_api_user", "password": "client-secret",
            "max_connections": 3, "quota_gb": 1.5, "expiry_days": 30
        })
        self.assertEqual(created.status_code, 200, created.text)
        self.assertEqual(created.json()["credentials"]["max_connections"], 3)
        listed = self.client.get("/api/openvpn/accounts")
        account = next(x for x in listed.json()["accounts"] if x["username"] == "openvpn_api_user")
        self.assertEqual(account["max_connections"], 3)
        renewed = self.client.post("/api/openvpn/accounts/openvpn_api_user/renew",
            headers=self.headers(), json={"add_days": 10, "clear_quota": True, "reset_usage": True})
        self.assertEqual(renewed.status_code, 200, renewed.text)
        self.assertIsNone(renewed.json()["quota_bytes"])
        disabled = self.client.post("/api/openvpn/accounts/openvpn_api_user/enabled",
            headers=self.headers(), json={"enabled": False})
        self.assertEqual(disabled.status_code, 200, disabled.text)
        enabled = self.client.post("/api/openvpn/accounts/openvpn_api_user/enabled",
            headers=self.headers(), json={"enabled": True})
        self.assertEqual(enabled.status_code, 200, enabled.text)
        deleted = self.client.delete("/api/openvpn/accounts/openvpn_api_user",
            headers=self.headers())
        self.assertEqual(deleted.status_code, 200, deleted.text)

    def test_openvpn_api_accepts_127_byte_credentials_and_rejects_128(self):
        username = "u" * 127
        password = "p" * 127
        created = self.client.post("/api/openvpn/accounts", headers=self.headers(), json={
            "username": username, "password": password
        })
        self.assertEqual(created.status_code, 200, created.text)
        self.assertEqual(created.json()["credentials"]["username"], username)
        rejected = self.client.post("/api/openvpn/accounts", headers=self.headers(), json={
            "username": "v" * 128, "password": "p" * 128
        })
        self.assertEqual(rejected.status_code, 422, rejected.text)

    def test_openvpn_profile_download_is_admin_only(self):
        profile = Path(_TMP.name) / "client.ovpn"
        profile.write_text("client\\nremote vpn.example 1194 udp\\n", encoding="utf-8")
        with patch.dict(os.environ, {"MULTIX_OPENVPN_CLIENT_PROFILE": str(profile)}):
            response = self.client.get("/api/openvpn/client-profile")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("remote vpn.example", response.text)

    def test_l2tp_account_api_lifecycle(self):
        with patch.object(app.privileged_client, "request", side_effect=self.fake_engine):
            created = self.client.post("/api/vpn/accounts", headers=self.headers(), json={
                "username": "api_customer", "quota_bytes": 5000000
            })
            self.assertEqual(created.status_code, 200, created.text)
            first_password = created.json()["credentials"]["password"]
            listed = self.client.get("/api/vpn/accounts")
            self.assertTrue(any(x["username"] == "api_customer" for x in listed.json()["accounts"]))
            disabled = self.client.post("/api/vpn/accounts/api_customer/enabled",
                headers=self.headers(), json={"enabled": False})
            self.assertEqual(disabled.status_code, 200, disabled.text)
            enabled = self.client.post("/api/vpn/accounts/api_customer/enabled",
                headers=self.headers(), json={"enabled": True})
            self.assertEqual(enabled.status_code, 200, enabled.text)
            self.assertNotEqual(first_password, enabled.json()["password"])
            deleted = self.client.delete("/api/vpn/accounts/api_customer", headers=self.headers())
            self.assertEqual(deleted.status_code, 200, deleted.text)

    def test_account_renewal_api_changes_quota_and_can_clear_it(self):
        with patch.object(app.privileged_client, "request", side_effect=self.fake_engine):
            created = self.client.post("/api/vpn/accounts", headers=self.headers(), json={
                "username": "renew_api_user", "quota_bytes": 5000
            })
            self.assertEqual(created.status_code, 200, created.text)
        with __import__("sqlite3").connect(app.DB_PATH) as conn:
            conn.execute("UPDATE vpn_accounts SET used_bytes=3500 WHERE username='renew_api_user'")
        renewed = self.client.post("/api/vpn/accounts/renew_api_user/renew",
            headers=self.headers(), json={"add_days": 30, "quota_bytes": 9000, "reset_usage": True})
        self.assertEqual(renewed.status_code, 200, renewed.text)
        self.assertEqual(renewed.json()["quota_bytes"], 9000)
        self.assertEqual(renewed.json()["used_bytes"], 0)
        unlimited = self.client.post("/api/vpn/accounts/renew_api_user/renew",
            headers=self.headers(), json={"add_days": 30, "clear_quota": True})
        self.assertEqual(unlimited.status_code, 200, unlimited.text)
        self.assertIsNone(unlimited.json()["quota_bytes"])

    def test_fulfillment_retry_repairs_expired_disabled_partial_account(self):
        plan = sales_engine.create_plan(app.DB_PATH, "Retry plan", 20, 2 * 1024**3, 250000, "IRR")
        customer = sales_engine.upsert_customer(app.DB_PATH, display_name="Retry customer")
        order = sales_engine.create_order(app.DB_PATH, customer["id"], plan["id"], "card_transfer")
        sales_engine.attach_receipt(app.DB_PATH, order["id"], "/tmp/test-receipt.jpg", "a" * 64)
        sales_engine.approve_manual(app.DB_PATH, order["id"])
        username = f"mx{order['id']}"
        chap = os.environ["MULTIX_CHAP_SECRETS"]
        l2tp_engine.create_account(app.DB_PATH, chap, app.SECRET, username, quota_bytes=100)
        l2tp_engine.set_enabled(app.DB_PATH, chap, app.SECRET, username, False)
        with __import__("sqlite3").connect(app.DB_PATH) as conn:
            conn.execute("UPDATE vpn_accounts SET expires_at=1,used_bytes=100 WHERE username=?", (username,))
        result = fulfillment.fulfill_paid_order(app.DB_PATH, chap, app.SECRET, order["id"],
                                                 os.environ["MULTIX_ONLINE_DIR"])
        self.assertEqual(result["username"], username)
        self.assertTrue(result["password"])
        account = next(x for x in l2tp_engine.list_accounts(app.DB_PATH) if x["username"] == username)
        self.assertTrue(account["enabled"])
        self.assertEqual(account["quota_bytes"], 2 * 1024**3)
        self.assertEqual(account["used_bytes"], 0)
        self.assertGreater(account["expires_at"], int(__import__("time").time()))
        self.assertEqual(sales_engine.get_order(app.DB_PATH, order["id"])["status"], "fulfilled")

    def test_wireguard_panel_api_is_authenticated_and_uses_privileged_engine(self):
        config = {
            "interface": "mx123", "peer_endpoint": "peer.example.net:51820",
            "peer_public_key": "cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=",
            "local_address": "10.77.0.1/30", "peer_address": "10.77.0.2/30",
            "allowed_ips": ["192.168.50.0/24"], "traffic_mode": "site_to_site",
            "source_subnet": "", "wan_interface": "", "listen_port": 51820, "persistent_keepalive": 25,
        }
        denied = self.client.post("/api/wireguard/tunnels", json=config)
        self.assertEqual(denied.status_code, 403)
        with patch.object(app.privileged_client, "request", return_value={
            "interface": "mx123", "public_key": "local-public-key", "status": "up"
        }) as engine:
            created = self.client.post("/api/wireguard/tunnels", headers=self.headers(), json=config)
            self.assertEqual(created.status_code, 200, created.text)
            self.assertEqual(created.json()["public_key"], "local-public-key")
            engine.assert_called_with("wireguard_create", config=config)
            engine.reset_mock()
            engine.return_value = {"interface": "mx123", "status": "down", "peers": []}
            status = self.client.get("/api/wireguard/tunnels/mx123")
            self.assertEqual(status.status_code, 200, status.text)
            engine.assert_called_with("wireguard_status", interface="mx123")
            engine.reset_mock()
            engine.return_value = {"interface": "mx123", "status": "deleted"}
            deleted = self.client.delete("/api/wireguard/tunnels/mx123", headers=self.headers())
            self.assertEqual(deleted.status_code, 200, deleted.text)
            engine.assert_called_with("wireguard_delete", interface="mx123")

    def test_wireguard_exit_gateway_api_accepts_derived_routes(self):
        config = {
            "interface": "mx456", "peer_endpoint": "peer.example.net:51820",
            "peer_public_key": "cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=",
            "local_address": "10.77.0.2/30", "peer_address": "10.77.0.1/30",
            "allowed_ips": [], "traffic_mode": "exit_gateway",
            "source_subnet": "192.168.42.0/24", "wan_interface": "ens3",
            "listen_port": 51820, "persistent_keepalive": 25,
        }
        with patch.object(app.privileged_client, "request", return_value={
            "interface": "mx456", "public_key": "exit-public-key", "status": "up"
        }) as engine:
            created = self.client.post("/api/wireguard/tunnels", headers=self.headers(), json=config)
            self.assertEqual(created.status_code, 200, created.text)
            engine.assert_called_with("wireguard_create", config=config)

    def test_plan_activation_api_stops_new_orders_and_can_reactivate(self):
        plan = self.client.post("/api/sales/plans", headers=self.headers(), json={
            "name": "Toggle plan", "duration_days": 30, "quota_bytes": None,
            "price_minor": 1000, "currency": "IRR"
        })
        self.assertEqual(plan.status_code, 200, plan.text)
        plan_id = plan.json()["plan"]["id"]
        paused = self.client.post(f"/api/sales/plans/{plan_id}/active",
            headers=self.headers(), json={"active": False})
        self.assertEqual(paused.status_code, 200, paused.text)
        self.assertEqual(paused.json()["plan"]["active"], 0)
        active_plans = self.client.get("/api/sales/plans", headers=self.headers()).json()["plans"]
        self.assertFalse(any(x["id"] == plan_id and x["active"] for x in active_plans))
        customer = self.client.post("/api/sales/customers", headers=self.headers(), json={
            "display_name": "Toggle buyer"
        }).json()["customer"]
        rejected = self.client.post("/api/sales/orders", headers=self.headers(), json={
            "customer_id": customer["id"], "plan_id": plan_id, "payment_method": "card_transfer"
        })
        self.assertEqual(rejected.status_code, 400)
        resumed = self.client.post(f"/api/sales/plans/{plan_id}/active",
            headers=self.headers(), json={"active": True})
        self.assertEqual(resumed.status_code, 200, resumed.text)
        self.assertEqual(resumed.json()["plan"]["active"], 1)

    def test_plan_activation_api_requires_admin_and_csrf(self):
        plan = self.client.post("/api/sales/plans", headers=self.headers(), json={
            "name": "Protected toggle", "duration_days": 30, "quota_bytes": None,
            "price_minor": 1000, "currency": "IRR"
        }).json()["plan"]
        self.client.cookies.clear()
        denied = self.client.post(f"/api/sales/plans/{plan['id']}/active", json={"active": False})
        self.assertIn(denied.status_code, (401, 403))

    def test_sales_manual_payment_and_fulfillment_api(self):
        with patch.object(app.privileged_client, "request", side_effect=self.fake_engine):
            plan = self.client.post("/api/sales/plans", headers=self.headers(), json={
                "name": "30 days test", "duration_days": 30, "quota_bytes": 1000000,
                "price_minor": 250000, "currency": "IRR"
            })
            self.assertEqual(plan.status_code, 200, plan.text)
            customer = self.client.post("/api/sales/customers", headers=self.headers(), json={
                "display_name": "Test Buyer", "telegram_id": "123456789"
            })
            self.assertEqual(customer.status_code, 200, customer.text)
            order = self.client.post("/api/sales/orders", headers=self.headers(), json={
                "customer_id": customer.json()["customer"]["id"],
                "plan_id": plan.json()["plan"]["id"], "payment_method": "card_transfer"
            })
            self.assertEqual(order.status_code, 200, order.text)
            oid = order.json()["order"]["id"]
            receipt = self.client.post(f"/api/sales/orders/{oid}/receipt",
                headers=self.headers(), files={"receipt": ("receipt.png", bytes.fromhex("89504e470d0a1a0a") + b"receipt", "image/png")})
            self.assertEqual(receipt.status_code, 200, receipt.text)
            viewed = self.client.get(f"/api/sales/orders/{oid}/receipt")
            self.assertEqual(viewed.status_code, 200, viewed.text)
            self.assertEqual(viewed.headers.get("content-type"), "image/png")
            self.assertIn("inline", viewed.headers.get("content-disposition", ""))
            approved = self.client.post(f"/api/sales/orders/{oid}/approve", headers=self.headers())
            self.assertEqual(approved.status_code, 200, approved.text)
            self.assertEqual(approved.json()["username"], f"mx{oid}")
            self.assertTrue(approved.json()["password"])

    def test_zarinpal_checkout_callback_and_fulfillment(self):
        plan = self.client.post("/api/sales/plans", headers=self.headers(), json={
            "name": "Gateway API test", "duration_days": 15, "quota_bytes": None,
            "price_minor": 250000, "currency": "IRR"
        })
        customer = self.client.post("/api/sales/customers", headers=self.headers(), json={
            "display_name": "Gateway buyer", "telegram_id": "777001"
        })
        with patch.dict(os.environ, {"MULTIX_ZARINPAL_MERCHANT_ID": "merchant-test"}):
            order = self.client.post("/api/sales/orders", headers=self.headers(), json={
                "customer_id": customer.json()["customer"]["id"],
                "plan_id": plan.json()["plan"]["id"], "payment_method": "gateway"
            })
        oid = order.json()["order"]["id"]
        with patch.dict(os.environ, {
            "MULTIX_ZARINPAL_MERCHANT_ID": "merchant-test",
            "MULTIX_PUBLIC_URL": "https://panel.example"
        }), patch.object(app.gateway, "start_zarinpal", new=AsyncMock(return_value={
            "order_id": oid, "authority": "A-app-test", "payment_url": "https://pay.example/A-app-test",
            "amount_rials": 250000
        })):
            started = self.client.post(f"/api/sales/orders/{oid}/gateway/start", headers=self.headers())
        self.assertEqual(started.status_code, 200, started.text)
        sales_engine.save_gateway_authority(app.DB_PATH, oid, "A-app-test")
        sales_engine.mark_gateway_paid(app.DB_PATH, oid, "zarinpal", "A-app-test", True, "ref-123")
        with patch.object(app.gateway, "verify_zarinpal", new=AsyncMock(return_value={
            "order_id": oid, "verified": True, "already_processed": True, "gateway_ref": "ref-123"
        })), patch.object(app.privileged_client, "request", side_effect=self.fake_engine):
            callback = self.client.get("/api/payments/zarinpal/callback?Authority=A-app-test&Status=OK")
        self.assertEqual(callback.status_code, 200, callback.text)
        self.assertIn("پرداخت تأیید شد", callback.text)
        self.assertIn(f"mx{oid}", callback.text)

    def test_unverified_gateway_cancel_callback_keeps_order_pending(self):
        plan = self.client.post("/api/sales/plans", headers=self.headers(), json={
            "name": "Pending callback plan", "duration_days": 10, "quota_bytes": None,
            "price_minor": 100000, "currency": "IRR"
        })
        customer = self.client.post("/api/sales/customers", headers=self.headers(), json={
            "display_name": "Callback buyer"
        })
        with patch.dict(os.environ, {"MULTIX_ZARINPAL_MERCHANT_ID": "merchant-test"}):
            order = self.client.post("/api/sales/orders", headers=self.headers(), json={
                "customer_id": customer.json()["customer"]["id"],
                "plan_id": plan.json()["plan"]["id"], "payment_method": "gateway"
            })
        self.assertEqual(order.status_code, 200, order.text)
        oid = order.json()["order"]["id"]
        sales_engine.save_gateway_authority(app.DB_PATH, oid, "A-cancel-unverified")
        response = self.client.get(
            "/api/payments/zarinpal/callback?Authority=A-cancel-unverified&Status=NOK")
        self.assertEqual(response.status_code, 200)
        self.assertIn("تأیید نشد", response.text)
        self.assertEqual(sales_engine.get_order(app.DB_PATH, oid)["status"], "pending")

    def test_sales_summary_requires_admin_session(self):
        self.client.cookies.clear()
        response = self.client.get("/api/sales/summary")
        self.assertEqual(response.status_code, 401)

    def test_customer_account_status_api_shows_online_usage_without_secrets(self):
        customer = sales_engine.upsert_customer(app.DB_PATH, "998877", "statusbuyer", "Status Buyer")
        plan = sales_engine.create_plan(app.DB_PATH, "Status plan", 30, 10_000_000, 250000, "IRR")
        order = sales_engine.create_order(app.DB_PATH, customer["id"], plan["id"], "gateway")
        sales_engine.mark_gateway_paid(app.DB_PATH, order["id"], "test", "status-api-event", True)
        username = "mxstatusapi"
        l2tp_engine.create_account(app.DB_PATH, os.environ["MULTIX_CHAP_SECRETS"], app.SECRET,
            username, 2_000_000_000, 10_000_000, "password-not-returned")
        with sales_engine.connect(app.DB_PATH) as conn:
            conn.execute("INSERT INTO order_fulfillments(order_id,vpn_username,fulfilled_at) VALUES(?,?,?)",
                (order["id"], username, 1))
            conn.execute("INSERT INTO vpn_sessions(username,iface,remote_ip,started_at) VALUES(?,?,?,?)",
                (username, "ppp88", "198.51.100.88", 1))
        response = self.client.get(f"/api/sales/customers/{customer['id']}/accounts")
        self.assertEqual(response.status_code, 200, response.text)
        account = response.json()["accounts"][0]
        self.assertEqual(account["username"], username)
        self.assertEqual(account["online_sessions"], 1)
        self.assertNotIn("password_hash", account)

    def test_audit_endpoint(self):
        response = self.client.get("/api/audit")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(any(x["action"] == "admin_login" for x in response.json()["events"]))


    def test_paid_renewal_order_keeps_customer_vpn_username(self):
        customer = sales_engine.upsert_customer(app.DB_PATH, "renewal-telegram", "renewalbuyer", "Renewal Buyer")
        plan = sales_engine.create_plan(app.DB_PATH, "Renewal plan", 30, 2_000_000_000, 250000, "IRR")
        original = sales_engine.create_order(app.DB_PATH, customer["id"], plan["id"], "gateway")
        sales_engine.mark_gateway_paid(app.DB_PATH, original["id"], "test", "renewal-original-paid", True)
        sales_engine.claim_fulfillment(app.DB_PATH, original["id"])
        username = "existing-renewal-account"
        l2tp_engine.create_account(app.DB_PATH, os.environ["MULTIX_CHAP_SECRETS"], app.SECRET,
            username, int(__import__("time").time()) + 86400, 1_000_000_000, "original-password")
        sales_engine.mark_fulfilled(app.DB_PATH, original["id"], username)
        created = self.client.post("/api/sales/orders", headers=self.headers(), json={
            "customer_id": customer["id"], "plan_id": plan["id"],
            "payment_method": "card_transfer", "renew_username": username
        })
        self.assertEqual(created.status_code, 200, created.text)
        order_id = created.json()["order"]["id"]
        self.assertEqual(created.json()["order"]["renew_username"], username)
        receipt = self.client.post(f"/api/sales/orders/{order_id}/receipt",
            headers=self.headers(), files={"receipt": ("receipt.png",
                bytes.fromhex("89504e470d0a1a0a") + b"receipt", "image/png")})
        self.assertEqual(receipt.status_code, 200, receipt.text)
        with patch.object(app.privileged_client, "request", side_effect=self.fake_engine):
            approved = self.client.post(f"/api/sales/orders/{order_id}/approve", headers=self.headers())
        self.assertEqual(approved.status_code, 200, approved.text)
        self.assertEqual(approved.json()["username"], username)
        self.assertTrue(approved.json()["password"])
        self.assertTrue(approved.json()["renewal"])
        self.assertEqual(sales_engine.get_order(app.DB_PATH, order_id)["vpn_username"], username)
        reviewed = next(row for row in sales_engine.list_orders(app.DB_PATH) if row["id"] == order_id)
        self.assertEqual(reviewed["review_decision"], "approved")
        self.assertTrue(reviewed["reviewed_by"])
        self.assertEqual(len(sales_engine.customer_accounts(app.DB_PATH, customer["id"])), 1)

    def test_order_api_rejects_renewal_of_another_customers_account(self):
        first = sales_engine.upsert_customer(app.DB_PATH, "owner-1", "owner1", "Owner")
        second = sales_engine.upsert_customer(app.DB_PATH, "owner-2", "owner2", "Not owner")
        plan = sales_engine.create_plan(app.DB_PATH, "Ownership plan", 30, None, 1000, "IRR")
        original = sales_engine.create_order(app.DB_PATH, first["id"], plan["id"], "gateway")
        sales_engine.mark_gateway_paid(app.DB_PATH, original["id"], "test", "owner-original-paid", True)
        sales_engine.claim_fulfillment(app.DB_PATH, original["id"])
        l2tp_engine.create_account(app.DB_PATH, os.environ["MULTIX_CHAP_SECRETS"], app.SECRET,
            "private-owner-account", int(__import__("time").time()) + 86400, None, "owner-password")
        sales_engine.mark_fulfilled(app.DB_PATH, original["id"], "private-owner-account")
        denied = self.client.post("/api/sales/orders", headers=self.headers(), json={
            "customer_id": second["id"], "plan_id": plan["id"],
            "payment_method": "card_transfer", "renew_username": "private-owner-account"
        })
        self.assertEqual(denied.status_code, 400)

    def test_customer_order_history_api_is_protected_and_customer_scoped(self):
        customer = sales_engine.upsert_customer(app.DB_PATH, "history-owner", "historyowner", "History Owner")
        other = sales_engine.upsert_customer(app.DB_PATH, "history-other", "historyother", "Other")
        plan = sales_engine.create_plan(app.DB_PATH, "History plan", 14, None, 12000, "IRR")
        own = sales_engine.create_order(app.DB_PATH, customer["id"], plan["id"], "card_transfer")
        sales_engine.attach_receipt(app.DB_PATH, own["id"], "/private/history.png", "f" * 64)
        sales_engine.create_order(app.DB_PATH, other["id"], plan["id"], "gateway")
        response = self.client.get(f"/api/sales/customers/{customer['id']}/orders")
        self.assertEqual(response.status_code, 200, response.text)
        rows = response.json()["orders"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["id"], own["id"])
        self.assertEqual(rows[0]["status"], "review")
        self.assertNotIn("stored_path", rows[0])
        self.client.cookies.clear()
        denied = self.client.get(f"/api/sales/customers/{customer['id']}/orders")
        self.assertEqual(denied.status_code, 401)

    def test_manual_receipt_rejection_records_admin_identity(self):
        customer = sales_engine.upsert_customer(app.DB_PATH, "review-reject-customer", "reviewreject", "Review Reject")
        plan = sales_engine.create_plan(app.DB_PATH, "Reject review plan", 7, None, 1000, "IRR")
        order = sales_engine.create_order(
            app.DB_PATH, customer["id"], plan["id"], "card_transfer")
        sales_engine.attach_receipt(
            app.DB_PATH, order["id"], "/private/reject-review.png", "9" * 64)
        response = self.client.post(
            f"/api/sales/orders/{order['id']}/reject", headers=self.headers(),
            json={"note": "مبلغ رسید با سفارش مغایر است"})
        self.assertEqual(response.status_code, 200, response.text)
        row = next(x for x in sales_engine.list_orders(app.DB_PATH) if x["id"] == order["id"])
        self.assertEqual(row["review_decision"], "rejected")
        self.assertTrue(row["reviewed_by"])
        self.assertEqual(row["review_note"], "مبلغ رسید با سفارش مغایر است")
        self.assertEqual(row["status"], "rejected")

if __name__ == "__main__":
    unittest.main()

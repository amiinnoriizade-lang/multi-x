import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_TMP = tempfile.TemporaryDirectory()
os.environ["MULTIX_SESSION_SECRET"] = "test-secret-" + ("x" * 48)
os.environ["MULTIX_DB"] = str(Path(_TMP.name) / "test.sqlite3")
os.environ["MULTIX_COOKIE_SECURE"] = "0"
os.environ["MULTIX_ADMIN_USER"] = "admin"
os.environ["MULTIX_ADMIN_PASSWORD"] = "initial-password-123"
os.environ["MULTIX_CHAP_SECRETS"] = str(Path(_TMP.name) / "chap-secrets")
os.environ["MULTIX_ONLINE_DIR"] = str(Path(_TMP.name) / "online")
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
        response = self.client.post("/api/auth/login", json={
            "username": "admin", "password": "initial-password-123"
        })
        self.assertEqual(response.status_code, 200, response.text)
        self.csrf = response.json()["csrf_token"]

    def headers(self):
        return {"X-CSRF-Token": self.csrf}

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

    def test_l2tp_account_api_lifecycle(self):
        with patch.object(app, "require_linux_root", lambda: None):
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

    def test_audit_endpoint(self):
        response = self.client.get("/api/audit")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(any(x["action"] == "admin_login" for x in response.json()["events"]))


if __name__ == "__main__":
    unittest.main()

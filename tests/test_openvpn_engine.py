import csv
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import openvpn_engine as ov


class OpenVPNEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "db.sqlite")
        self.status = Path(self.tmp.name) / "status.log"
        ov.init_schema(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def create(self, username="client1", password="secret", **kwargs):
        return ov.create_account(self.db, username, password, **kwargs)

    def write_status(self, clients):
        with self.status.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(["TITLE", "OpenVPN 2.6"])
            writer.writerow(["TIME", "2026-12-15 12:00:00", "1765800000"])
            writer.writerow(["HEADER", "CLIENT_LIST", "Common Name", "Real Address",
                             "Bytes Received", "Bytes Sent", "Connected Since",
                             "Connected Since (time_t)", "Username", "Client ID",
                             "Peer ID", "Data Channel Cipher"])
            for username, remote, rx, tx in clients:
                writer.writerow(["CLIENT_LIST", username, remote, rx, tx,
                                 "2026-12-15 11:00:00", "1765796400",
                                 username, "1", "1", "AES-256-GCM"])
            writer.writerow(["END"])

    def test_installed_auth_and_session_hooks_run_end_to_end(self):
        import os
        import subprocess
        root = Path(__file__).resolve().parents[1]
        self.create()
        auth_file = Path(self.tmp.name) / "credentials"
        auth_file.write_text("client1\nsecret\n", encoding="utf-8")
        env = os.environ.copy()
        env["MULTIX_OPENVPN_DB"] = self.db
        auth = subprocess.run(
            [__import__("sys").executable, str(root / "scripts/multix-openvpn-auth"), str(auth_file)],
            env=env, capture_output=True, text=True,
        )
        self.assertEqual(auth.returncode, 0, auth.stderr)

        env.update({
            "username": "client1",
            "common_name": "client1",
            "trusted_ip": "198.51.100.10",
            "trusted_port": "40001",
        })
        connected = subprocess.run(
            [__import__("sys").executable, str(root / "scripts/multix-openvpn-connect")],
            env=env, capture_output=True, text=True,
        )
        self.assertEqual(connected.returncode, 0, connected.stderr)
        disconnected = subprocess.run(
            [__import__("sys").executable, str(root / "scripts/multix-openvpn-disconnect")],
            env={**env, "bytes_received": "120", "bytes_sent": "80"},
            capture_output=True, text=True,
        )
        self.assertEqual(disconnected.returncode, 0, disconnected.stderr)
        self.assertEqual(ov.list_accounts(self.db)[0]["used_bytes"], 200)

    def test_auth_hook_rejects_bad_password(self):
        import os
        import subprocess
        import sys
        root = Path(__file__).resolve().parents[1]
        self.create()
        auth_file = Path(self.tmp.name) / "credentials"
        auth_file.write_text("client1\nwrong\n", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(root / "scripts/multix-openvpn-auth"), str(auth_file)],
            env={**os.environ, "MULTIX_OPENVPN_DB": self.db}, capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 0)

    def test_management_disconnect_uses_remote_endpoint_command(self):
        import socket
        import threading
        path = str(Path(self.tmp.name) / "management.sock")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(path)
        server.listen(1)
        received = []

        def serve():
            conn, _ = server.accept()
            with conn:
                conn.sendall(b"OpenVPN Management Interface\n")
                received.append(conn.recv(1024))
                conn.sendall(b"SUCCESS: 198.51.100.10:40001 found, 1 client(s) killed\n")
            server.close()

        thread = threading.Thread(target=serve)
        thread.start()
        self.create()
        ov.session_connect(self.db, "client1", "198.51.100.10", 40001)
        self.assertTrue(ov.disconnect_user(path, "client1", self.db))
        thread.join(timeout=3)
        self.assertEqual(received, [b"kill 198.51.100.10:40001\n"])

    def test_password_is_salted_and_authentication_checks_account_state(self):
        self.create()
        row = ov.list_accounts(self.db)[0]
        self.assertNotIn("password_hash", row)
        self.assertNotIn("password_salt", row)
        self.assertTrue(ov.authenticate(self.db, "client1", "secret"))
        self.assertFalse(ov.authenticate(self.db, "client1", "wrong"))
        ov.set_enabled(self.db, "client1", False)
        self.assertFalse(ov.authenticate(self.db, "client1", "secret"))

    def test_concurrent_limit_is_enforced_transactionally(self):
        self.create(max_connections=1)
        first = ov.session_connect(self.db, "client1", "198.51.100.10", 40001)
        self.assertFalse(first["already_connected"])
        with self.assertRaisesRegex(ov.OpenVPNError, "Maximum concurrent"):
            ov.session_connect(self.db, "client1", "198.51.100.11", 40002)
        self.assertTrue(ov.session_down(self.db, "client1", "198.51.100.10", 40001))
        second = ov.session_connect(self.db, "client1", "198.51.100.11", 40002)
        self.assertFalse(second["already_connected"])

    def test_duplicate_connect_is_idempotent_and_same_endpoint_can_reconnect(self):
        self.create(max_connections=2)
        first = ov.session_connect(self.db, "client1", "198.51.100.10", 40001)
        again = ov.session_connect(self.db, "client1", "198.51.100.10", 40001)
        self.assertEqual(first["session_key"], again["session_key"])
        self.assertTrue(again["already_connected"])
        ov.session_down(self.db, "client1", "198.51.100.10", 40001)
        next_session = ov.session_connect(self.db, "client1", "198.51.100.10", 40001)
        self.assertFalse(next_session["already_connected"])

    def test_session_down_accounts_final_absolute_counters(self):
        self.create()
        ov.session_connect(self.db, "client1", "198.51.100.10", 40001)
        self.assertTrue(ov.session_down(self.db, "client1", "198.51.100.10", 40001,
                                       rx_bytes=120, tx_bytes=80))
        account = ov.list_accounts(self.db)[0]
        self.assertEqual(account["used_bytes"], 200)
        with ov.connect(self.db) as c:
            row = c.execute("SELECT ended_at,rx_bytes,tx_bytes FROM openvpn_sessions").fetchone()
        self.assertIsNotNone(row["ended_at"])
        self.assertEqual((row["rx_bytes"], row["tx_bytes"]), (120, 80))

    def test_renewal_cannot_reenable_disabled_account_with_live_session(self):
        self.create()
        ov.session_connect(self.db, "client1", "198.51.100.10", 40001)
        ov.set_enabled(self.db, "client1", False)
        with self.assertRaisesRegex(ov.OpenVPNError, "session disconnecting"):
            ov.renew_account(self.db, "client1", 30, reset_usage=True)
        ov.session_down(self.db, "client1", "198.51.100.10", 40001)
        renewed = ov.renew_account(self.db, "client1", 30, reset_usage=True)
        self.assertGreater(renewed["expires_at"], 0)

    def test_zero_quota_means_unlimited_and_zero_renewal_clears_quota(self):
        self.create(quota_bytes=0)
        self.assertIsNone(ov.list_accounts(self.db)[0]["quota_bytes"])
        self.create(username="limited", password="secret", quota_bytes=100)
        renewed = ov.renew_account(self.db, "limited", 30, quota_bytes=0)
        self.assertIsNone(renewed["quota_bytes"])

    def test_status_poll_accounts_traffic_and_disconnects_exhausted_user(self):
        self.create(quota_bytes=250)
        ov.session_connect(self.db, "client1", "198.51.100.10", 40001)
        self.write_status([("client1", "198.51.100.10:40001", 100, 200)])
        with patch.object(ov, "disconnect_user", return_value=True) as kill:
            result = ov.poll_accounting(self.db, str(self.status), "/run/fake.sock")
        self.assertEqual(result["disabled_accounts"], ["client1"])
        self.assertEqual(result["disconnected_accounts"], ["client1"])
        self.assertFalse(ov.authenticate(self.db, "client1", "secret"))
        kill.assert_called_once_with("/run/fake.sock", "client1", self.db)
        self.assertEqual(ov.list_accounts(self.db)[0]["used_bytes"], 300)

    def test_status_parser_skips_clients_without_valid_remote_address(self):
        self.write_status([("client1", "UNDEF", 10, 20)])
        self.assertEqual(ov.parse_status(str(self.status)), {})

    def test_status_parser_normalizes_address_family_prefix(self):
        self.write_status([("client1", "[AF_INET]198.51.100.10:40001", 10, 20)])
        parsed = ov.parse_status(str(self.status))
        key = ov.session_key("client1", "198.51.100.10:40001")
        self.assertEqual(parsed[key]["rx_bytes"], 10)

    def test_status_missing_does_not_purge_active_sessions(self):
        self.create()
        ov.session_connect(self.db, "client1", "198.51.100.10", 40001, now=10)
        result = ov.poll_accounting(self.db, str(self.status), "/run/fake.sock", now=1000)
        self.assertEqual(result["counter_updates"], 0)
        self.assertFalse(result["status_available"])
        with ov.connect(self.db) as c:
            ended = c.execute("SELECT ended_at FROM openvpn_sessions").fetchone()[0]
        self.assertIsNone(ended)

    def test_disabled_session_is_disconnected_even_if_status_file_is_missing(self):
        self.create()
        ov.session_connect(self.db, "client1", "198.51.100.10", 40001)
        ov.set_enabled(self.db, "client1", False)
        with patch.object(ov, "disconnect_user", return_value=True) as kill:
            result = ov.poll_accounting(self.db, str(self.status), "/run/fake.sock")
        self.assertEqual(result["disconnected_accounts"], ["client1"])
        kill.assert_called_once_with("/run/fake.sock", "client1", self.db)

    def test_recovery_samples_final_status_and_closes_previous_sessions(self):
        self.create()
        ov.session_connect(self.db, "client1", "198.51.100.10", 40001, now=10)
        self.write_status([("client1", "198.51.100.10:40001", 100, 200)])
        ov.recover_sessions(self.db, str(self.status), "/run/fake.sock", now=50)
        self.assertEqual(ov.list_accounts(self.db)[0]["used_bytes"], 300)
        with ov.connect(self.db) as c:
            ended = c.execute("SELECT ended_at FROM openvpn_sessions").fetchone()[0]
        self.assertEqual(ended, 50)
        self.assertFalse(ov.session_connect(
            self.db, "client1", "198.51.100.10", 40001, now=51
        )["already_connected"])

    def test_stale_sessions_are_closed_after_status_grace(self):
        self.create()
        ov.session_connect(self.db, "client1", "198.51.100.10", 40001, now=10)
        self.write_status([])
        ov.poll_accounting(self.db, str(self.status), "/run/fake.sock", now=30)
        with ov.connect(self.db) as c:
            ended = c.execute("SELECT ended_at FROM openvpn_sessions").fetchone()[0]
        self.assertEqual(ended, 30)

    def test_expired_account_cannot_authenticate_or_connect(self):
        self.create()
        with ov.connect(self.db) as c:
            c.execute("UPDATE openvpn_accounts SET expires_at=1 WHERE username='client1'")
        self.assertFalse(ov.authenticate(self.db, "client1", "secret", now=2))
        with self.assertRaisesRegex(ov.OpenVPNError, "expired"):
            ov.session_connect(self.db, "client1", "198.51.100.10", 40001, now=2)

    def test_deleted_username_cannot_be_reused_until_session_ends(self):
        self.create()
        ov.session_connect(self.db, "client1", "198.51.100.10", 40001)
        ov.delete_account(self.db, "client1")
        with self.assertRaisesRegex(ov.OpenVPNError, "disconnecting"):
            self.create()
        ov.session_down(self.db, "client1", "198.51.100.10", 40001)
        self.create()

    def test_127_byte_credentials_are_supported_and_128_byte_values_rejected(self):
        username = "u" * 127
        password = "p" * 127
        self.create(username=username, password=password)
        self.assertTrue(ov.authenticate(self.db, username, password))
        with self.assertRaises(ov.OpenVPNError):
            self.create(username="v" * 128, password="secret")
        with self.assertRaisesRegex(ov.OpenVPNError, "127 UTF-8 bytes"):
            self.create(username="valid", password="p" * 128)

    def test_invalid_username_password_and_connection_limit_are_rejected(self):
        with self.assertRaises(ov.OpenVPNError):
            self.create(username="bad name")
        with self.assertRaises(ov.OpenVPNError):
            self.create(username="ok", password="bad\npassword")
        with self.assertRaisesRegex(ov.OpenVPNError, "between 1 and 128"):
            self.create(username="ok", max_connections=0)


if __name__ == "__main__":
    unittest.main()

import tempfile
import unittest
from pathlib import Path

from l2tp_engine import (
    L2TPError, create_account, delete_account, init_schema, list_accounts,
    active_sessions, online_accounts, renew_account, set_enabled, session_up, poll_accounting, session_down,
    _terminate_pppd_iface,
)


class L2TPEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "db.sqlite")
        self.chap = str(Path(self.tmp.name) / "chap-secrets")
        self.online = Path(self.tmp.name) / "online"
        self.online.mkdir()
        Path(self.chap).write_text("# existing config\nlegacy l2tp-server secret *\n")
        init_schema(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_chap_file_permissions_are_private_after_atomic_write(self):
        import stat
        create_account(self.db, self.chap, "x" * 40, "private_chap_user")
        mode = stat.S_IMODE(Path(self.chap).stat().st_mode)
        self.assertEqual(mode, 0o600)

    def test_zero_quota_means_unlimited_and_does_not_block_session(self):
        created = create_account(self.db, self.chap, "x" * 40, "unlimited_zero", quota_bytes=0)
        self.assertIsNone(created["quota_bytes"])
        self.assertIsNone(list_accounts(self.db)[0]["quota_bytes"])
        sysroot = Path(self.tmp.name) / "sys-zero-quota"
        stats = sysroot / "ppp61" / "statistics"
        stats.mkdir(parents=True)
        (stats / "rx_bytes").write_text("0")
        (stats / "tx_bytes").write_text("0")
        session_up(self.db, str(self.online), "unlimited_zero", "ppp61",
                   sysfs_dir=str(sysroot))
        self.assertEqual(len(active_sessions(self.db, str(sysroot))), 1)

    def test_schema_migration_normalizes_legacy_zero_quota(self):
        create_account(self.db, self.chap, "x" * 40, "legacy_zero_quota")
        with __import__("sqlite3").connect(self.db) as conn:
            conn.execute("UPDATE vpn_accounts SET quota_bytes=0 WHERE username='legacy_zero_quota'")
        init_schema(self.db)
        row = next(item for item in list_accounts(self.db) if item["username"] == "legacy_zero_quota")
        self.assertIsNone(row["quota_bytes"])

    def test_create_and_list_without_touching_unmanaged_lines(self):
        created = create_account(self.db, self.chap, "x" * 40, "customer_1", quota_bytes=100000)
        self.assertEqual(len(created["password"]), 20)
        self.assertIn("legacy l2tp-server secret *", Path(self.chap).read_text())
        self.assertIn('"customer_1" l2tp-server "', Path(self.chap).read_text())
        self.assertEqual(list_accounts(self.db)[0]["username"], "customer_1")

    def test_long_custom_credentials_and_special_characters(self):
        username = "customer service " + "u" * 200
        password = 'pass \\ "word" ' + "x" * 210
        created = create_account(self.db, self.chap, "x" * 40, username, password=password)
        self.assertEqual(created["username"], username)
        self.assertEqual(created["password"], password)
        import shlex
        entry = [line for line in Path(self.chap).read_text().splitlines()
                 if line.startswith('"customer ')][0]
        fields = shlex.split(entry)
        self.assertEqual(fields[0], username)
        self.assertEqual(fields[2], password)

    def test_l2tp_credentials_accept_exact_pppd_byte_limits(self):
        username = "u" * 255
        password = "p" * 256
        created = create_account(self.db, self.chap, "x" * 40, username, password=password)
        self.assertEqual(created["username"], username)
        self.assertEqual(created["password"], password)

    def test_l2tp_credentials_reject_values_over_pppd_byte_limits(self):
        too_long_username = "u" * 256
        with self.assertRaisesRegex(L2TPError, "255 UTF-8 bytes"):
            create_account(self.db, self.chap, "x" * 40, too_long_username)
        too_long_password = "p" * 257
        with self.assertRaisesRegex(L2TPError, "256 UTF-8 bytes"):
            create_account(self.db, self.chap, "x" * 40, "bounded_password",
                           password=too_long_password)

    def test_duplicate_and_invalid_names_rejected(self):
        with self.assertRaises(L2TPError):
            create_account(self.db, self.chap, "x" * 40, "bad\nname")
        create_account(self.db, self.chap, "x" * 40, "customer_2")
        with self.assertRaises(L2TPError):
            create_account(self.db, self.chap, "x" * 40, "customer_2")

    def test_disable_enable_rotates_secret(self):
        first = create_account(self.db, self.chap, "x" * 40, "customer_3")
        disabled = set_enabled(self.db, self.chap, "x" * 40, "customer_3", False)
        self.assertTrue(disabled["changed"])
        self.assertNotIn("customer_3 l2tp-server", Path(self.chap).read_text())
        enabled = set_enabled(self.db, self.chap, "x" * 40, "customer_3", True)
        self.assertNotEqual(first["password"], enabled["password"])
        self.assertIn(enabled["password"], Path(self.chap).read_text())

    def test_disable_rolls_back_chap_entry_when_database_update_fails(self):
        import sqlite3
        create_account(self.db, self.chap, "x" * 40, "rollback_disable")
        before = Path(self.chap).read_text()
        with sqlite3.connect(self.db) as conn:
            conn.execute("""CREATE TRIGGER reject_disable BEFORE UPDATE OF enabled ON vpn_accounts
                BEGIN SELECT RAISE(ABORT, 'forced update failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            set_enabled(self.db, self.chap, "x" * 40, "rollback_disable", False)
        self.assertEqual(Path(self.chap).read_text(), before)
        self.assertTrue(list_accounts(self.db)[0]["enabled"])

    def test_enable_rolls_back_chap_entry_when_database_update_fails(self):
        import sqlite3
        create_account(self.db, self.chap, "x" * 40, "rollback_enable")
        set_enabled(self.db, self.chap, "x" * 40, "rollback_enable", False)
        before = Path(self.chap).read_text()
        with sqlite3.connect(self.db) as conn:
            conn.execute("""CREATE TRIGGER reject_enable BEFORE UPDATE OF enabled ON vpn_accounts
                BEGIN SELECT RAISE(ABORT, 'forced update failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            set_enabled(self.db, self.chap, "x" * 40, "rollback_enable", True)
        self.assertEqual(Path(self.chap).read_text(), before)
        self.assertFalse(list_accounts(self.db)[0]["enabled"])

    def test_delete_rolls_back_chap_entry_when_database_delete_fails(self):
        import sqlite3
        create_account(self.db, self.chap, "x" * 40, "rollback_delete")
        before = Path(self.chap).read_text()
        with sqlite3.connect(self.db) as conn:
            conn.execute("""CREATE TRIGGER reject_delete BEFORE DELETE ON vpn_accounts
                BEGIN SELECT RAISE(ABORT, 'forced delete failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            delete_account(self.db, self.chap, "rollback_delete")
        self.assertEqual(Path(self.chap).read_text(), before)
        self.assertEqual(list_accounts(self.db)[0]["username"], "rollback_delete")

    def test_account_cannot_be_reenabled_until_old_ppp_session_ends(self):
        create_account(self.db, self.chap, "x" * 40, "reenable_after_disconnect")
        sysroot = Path(self.tmp.name) / "sys"
        stats = sysroot / "ppp51" / "statistics"
        stats.mkdir(parents=True)
        (stats / "rx_bytes").write_text("0")
        (stats / "tx_bytes").write_text("0")
        session_up(self.db, str(self.online), "reenable_after_disconnect", "ppp51",
                   sysfs_dir=str(sysroot))
        set_enabled(self.db, self.chap, "x" * 40, "reenable_after_disconnect", False)
        with self.assertRaisesRegex(L2TPError, "still disconnecting"):
            set_enabled(self.db, self.chap, "x" * 40, "reenable_after_disconnect", True)
        session_down(self.db, str(self.online), "ppp51", sysfs_dir=str(sysroot), username="reenable_after_disconnect")
        enabled = set_enabled(self.db, self.chap, "x" * 40, "reenable_after_disconnect", True)
        self.assertTrue(enabled["changed"])
        self.assertTrue(enabled["password"])

    def test_expired_or_exhausted_account_cannot_be_enabled_until_renewed(self):
        create_account(self.db, self.chap, "x" * 40, "blocked_enable", quota_bytes=100)
        with __import__("sqlite3").connect(self.db) as conn:
            conn.execute("UPDATE vpn_accounts SET expires_at=1 WHERE username='blocked_enable'")
        set_enabled(self.db, self.chap, "x" * 40, "blocked_enable", False)
        with self.assertRaisesRegex(L2TPError, "expired"):
            set_enabled(self.db, self.chap, "x" * 40, "blocked_enable", True)
        renew_account(self.db, "blocked_enable", add_days=30, quota_bytes=200, reset_usage=True)
        enabled = set_enabled(self.db, self.chap, "x" * 40, "blocked_enable", True)
        self.assertTrue(enabled["changed"])
        self.assertTrue(enabled["password"])

        set_enabled(self.db, self.chap, "x" * 40, "blocked_enable", False)
        with __import__("sqlite3").connect(self.db) as conn:
            conn.execute("UPDATE vpn_accounts SET used_bytes=200 WHERE username='blocked_enable'")
        with self.assertRaisesRegex(L2TPError, "quota"):
            set_enabled(self.db, self.chap, "x" * 40, "blocked_enable", True)

    def test_disable_enable_preserves_quoted_long_username(self):
        username = "customer service " + "u" * 200
        create_account(self.db, self.chap, "x" * 40, username)
        set_enabled(self.db, self.chap, "x" * 40, username, False)
        enabled = set_enabled(self.db, self.chap, "x" * 40, username, True)
        import shlex
        entry = [line for line in Path(self.chap).read_text().splitlines()
                 if line.startswith('"customer service ')][0]
        fields = shlex.split(entry)
        self.assertEqual(fields[0], username)
        self.assertEqual(fields[2], enabled["password"])

    def test_renew_and_delete(self):
        create_account(self.db, self.chap, "x" * 40, "customer_4")
        renewed = renew_account(self.db, "customer_4", add_days=30)
        self.assertGreater(renewed["expires_at"], 0)
        delete_account(self.db, self.chap, "customer_4")
        self.assertEqual(list_accounts(self.db), [])
        self.assertNotIn("customer_4", Path(self.chap).read_text())

    def test_renew_can_change_quota_and_reset_usage(self):
        create_account(self.db, self.chap, "x" * 40, "renew_quota", quota_bytes=5000)
        with __import__("sqlite3").connect(self.db) as conn:
            conn.execute("UPDATE vpn_accounts SET used_bytes=4200 WHERE username='renew_quota'")
        renewed = renew_account(self.db, "renew_quota", add_days=14,
                                quota_bytes=9000, reset_usage=True)
        self.assertEqual(renewed["quota_bytes"], 9000)
        self.assertEqual(renewed["used_bytes"], 0)
        row = list_accounts(self.db)[0]
        self.assertEqual(row["quota_bytes"], 9000)
        self.assertEqual(row["used_bytes"], 0)

    def test_renew_can_make_quota_unlimited_without_reset(self):
        create_account(self.db, self.chap, "x" * 40, "unlimited_renew", quota_bytes=5000)
        with __import__("sqlite3").connect(self.db) as conn:
            conn.execute("UPDATE vpn_accounts SET used_bytes=1200 WHERE username='unlimited_renew'")
        renewed = renew_account(self.db, "unlimited_renew", add_days=7, quota_bytes=0)
        self.assertIsNone(renewed["quota_bytes"])
        self.assertEqual(renewed["used_bytes"], 1200)

    def test_session_accounting_and_quota_enforcement(self):
        create_account(self.db, self.chap, "x" * 40, "quota_user", quota_bytes=100)
        iface = Path(self.tmp.name) / "sys" / "ppp0" / "statistics"
        iface.mkdir(parents=True)
        (iface / "rx_bytes").write_text("0")
        (iface / "tx_bytes").write_text("0")
        sysfs = str(Path(self.tmp.name) / "sys")
        session_up(self.db, str(self.online), "quota_user", "ppp0", "198.51.100.8", sysfs_dir=sysfs)
        (iface / "rx_bytes").write_text("60")
        (iface / "tx_bytes").write_text("50")
        result = poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
                                 sysfs_dir=sysfs, pid_dir=self.tmp.name)
        self.assertEqual(result["disabled_accounts"], ["quota_user"])
        self.assertEqual(list_accounts(self.db)[0]["used_bytes"], 110)
        self.assertNotIn("quota_user l2tp-server", Path(self.chap).read_text())
        session_down(self.db, str(self.online), "ppp0", sysfs_dir=sysfs, username="quota_user")
        with __import__("sqlite3").connect(self.db) as conn:
            ended = conn.execute("SELECT ended_at FROM vpn_sessions WHERE iface='ppp0'").fetchone()[0]
        self.assertIsNotNone(ended)

    def test_poll_and_down_hooks_do_not_double_count_concurrent_counters(self):
        import threading
        import time
        from unittest.mock import patch
        import l2tp_engine

        create_account(self.db, self.chap, "x" * 40, "concurrent_account")
        sysroot = Path(self.tmp.name) / "sys"
        stats = sysroot / "ppp48" / "statistics"
        stats.mkdir(parents=True)
        rx, tx = stats / "rx_bytes", stats / "tx_bytes"
        rx.write_text("0")
        tx.write_text("0")
        session_up(self.db, str(self.online), "concurrent_account", "ppp48",
                   sysfs_dir=str(sysroot))
        rx.write_text("100")
        tx.write_text("50")

        poll_reading = threading.Event()
        release_poll = threading.Event()
        down_done = threading.Event()
        errors = []
        original = l2tp_engine._iface_counters

        def delayed_counters(iface, sysfs_dir="/sys/class/net"):
            if threading.current_thread().name == "poll-accounting":
                poll_reading.set()
                if not release_poll.wait(5):
                    raise RuntimeError("poll test timed out")
            return original(iface, sysfs_dir)

        def run_poll():
            try:
                poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
                                sysfs_dir=str(sysroot))
            except Exception as exc:
                errors.append(exc)

        def run_down():
            try:
                session_down(self.db, str(self.online), "ppp48", sysfs_dir=str(sysroot), username="concurrent_account")
            except Exception as exc:
                errors.append(exc)
            finally:
                down_done.set()

        with patch.object(l2tp_engine, "_iface_counters", side_effect=delayed_counters):
            poll_thread = threading.Thread(target=run_poll, name="poll-accounting")
            down_thread = threading.Thread(target=run_down, name="down-hook")
            poll_thread.start()
            self.assertTrue(poll_reading.wait(3))
            down_thread.start()
            time.sleep(0.1)
            self.assertFalse(down_done.is_set(), "down hook should wait for the accounting transaction")
            release_poll.set()
            poll_thread.join(3)
            down_thread.join(3)

        self.assertFalse(poll_thread.is_alive())
        self.assertFalse(down_thread.is_alive())
        self.assertEqual(errors, [])
        with __import__("sqlite3").connect(self.db) as conn:
            used = conn.execute(
                "SELECT used_bytes FROM vpn_accounts WHERE username='concurrent_account'"
            ).fetchone()[0]
            row = conn.execute(
                "SELECT rx_bytes,tx_bytes,ended_at FROM vpn_sessions WHERE iface='ppp48'"
            ).fetchone()
        self.assertEqual(used, 150)
        self.assertEqual((row[0], row[1]), (100, 50))
        self.assertIsNotNone(row[2])

    def test_counter_reset_does_not_freeze_accounting(self):
        create_account(self.db, self.chap, "x" * 40, "reset_user")
        iface = Path(self.tmp.name) / "sys" / "ppp7" / "statistics"
        iface.mkdir(parents=True)
        rx, tx = iface / "rx_bytes", iface / "tx_bytes"
        rx.write_text("0")
        tx.write_text("0")
        sysfs = str(Path(self.tmp.name) / "sys")
        session_up(self.db, str(self.online), "reset_user", "ppp7", sysfs_dir=sysfs)
        rx.write_text("100")
        tx.write_text("200")
        poll_accounting(self.db, self.chap, str(self.online), "x" * 40, sysfs_dir=sysfs)
        rx.write_text("5")
        tx.write_text("7")
        poll_accounting(self.db, self.chap, str(self.online), "x" * 40, sysfs_dir=sysfs)
        self.assertEqual(list_accounts(self.db)[0]["used_bytes"], 312)
        session_down(self.db, str(self.online), "ppp7", sysfs_dir=sysfs, username="reset_user")

    def test_poll_closes_session_when_ppp_interface_disappears(self):
        create_account(self.db, self.chap, "x" * 40, "drop_user")
        iface = Path(self.tmp.name) / "sys" / "ppp11" / "statistics"
        iface.mkdir(parents=True)
        (iface / "rx_bytes").write_text("12")
        (iface / "tx_bytes").write_text("34")
        sysfs = str(Path(self.tmp.name) / "sys")
        session_up(self.db, str(self.online), "drop_user", "ppp11", sysfs_dir=sysfs)
        self.assertTrue((self.online / "ppp11").exists())

        import shutil
        shutil.rmtree(Path(self.tmp.name) / "sys" / "ppp11")
        result = poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
                                 sysfs_dir=sysfs, now=1234567890)
        self.assertEqual(result["disabled_accounts"], [])
        self.assertFalse((self.online / "ppp11").exists())
        with __import__("sqlite3").connect(self.db) as conn:
            ended = conn.execute(
                "SELECT ended_at FROM vpn_sessions WHERE iface='ppp11'"
            ).fetchone()[0]
        self.assertEqual(ended, 1234567890)

    def test_transient_counter_read_error_keeps_existing_session_open(self):
        create_account(self.db, self.chap, "x" * 40, "read_error_user")
        iface_root = Path(self.tmp.name) / "sys" / "ppp12"
        stats = iface_root / "statistics"
        stats.mkdir(parents=True)
        (stats / "rx_bytes").write_text("0")
        (stats / "tx_bytes").write_text("0")
        sysfs = str(Path(self.tmp.name) / "sys")
        session_up(self.db, str(self.online), "read_error_user", "ppp12", sysfs_dir=sysfs)

        (stats / "rx_bytes").unlink()
        poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
                        sysfs_dir=sysfs, now=1234567890)
        with __import__("sqlite3").connect(self.db) as conn:
            ended = conn.execute(
                "SELECT ended_at FROM vpn_sessions WHERE iface='ppp12'"
            ).fetchone()[0]
        self.assertIsNone(ended)
        self.assertTrue((self.online / "ppp12").exists())

    def test_rejected_session_does_not_create_online_marker(self):
        iface = Path(self.tmp.name) / "sys" / "ppp8" / "statistics"
        iface.mkdir(parents=True)
        (iface / "rx_bytes").write_text("0")
        (iface / "tx_bytes").write_text("0")
        with self.assertRaises(L2TPError):
            session_up(self.db, str(self.online), "unknown_user", "ppp8",
                       sysfs_dir=str(Path(self.tmp.name) / "sys"),
                       pid_dir=self.tmp.name, proc_dir=str(Path(self.tmp.name) / "proc"))
        self.assertFalse((self.online / "ppp8").exists())
        with __import__("sqlite3").connect(self.db) as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM vpn_sessions WHERE iface='ppp8' AND ended_at IS NULL"
            ).fetchone()[0], 0)

    def test_database_failure_rejects_ppp_session_and_terminates_pppd(self):
        iface = Path(self.tmp.name) / "sys" / "ppp30" / "statistics"
        iface.mkdir(parents=True)
        (iface / "rx_bytes").write_text("0")
        (iface / "tx_bytes").write_text("0")
        pid_dir = Path(self.tmp.name) / "run-db-failure"
        proc_dir = Path(self.tmp.name) / "proc-db-failure"
        pid_dir.mkdir()
        (proc_dir / "9877").mkdir(parents=True)
        (pid_dir / "ppp30.pid").write_text("9877")
        (proc_dir / "9877" / "cmdline").write_bytes(
            b"pppd\x00file\x00options.xl2tpd\x00"
        )
        from unittest.mock import patch
        missing_db = str(Path(self.tmp.name) / "missing-dir" / "db.sqlite")
        with patch("l2tp_engine.os.kill") as kill:
            with self.assertRaises(Exception):
                session_up(missing_db, str(self.online), "db_failure_user", "ppp30",
                           sysfs_dir=str(Path(self.tmp.name) / "sys"),
                           pid_dir=str(pid_dir), proc_dir=str(proc_dir))
            kill.assert_called_once()

    def test_marker_failure_ends_session_and_terminates_pppd(self):
        create_account(self.db, self.chap, "x" * 40, "marker_user")
        iface = Path(self.tmp.name) / "sys" / "ppp10" / "statistics"
        iface.mkdir(parents=True)
        (iface / "rx_bytes").write_text("0")
        (iface / "tx_bytes").write_text("0")
        bad_online = Path(self.tmp.name) / "not-a-directory"
        bad_online.write_text("block mkdir")
        pid_dir = Path(self.tmp.name) / "run"
        proc_dir = Path(self.tmp.name) / "proc"
        pid_dir.mkdir()
        (proc_dir / "9876").mkdir(parents=True)
        (pid_dir / "ppp10.pid").write_text("9876")
        (proc_dir / "9876" / "cmdline").write_bytes(b"pppd\x00file\x00options.xl2tpd\x00")
        from unittest.mock import patch
        with patch("l2tp_engine.os.kill") as kill:
            with self.assertRaises(FileExistsError):
                session_up(self.db, str(bad_online), "marker_user", "ppp10",
                           sysfs_dir=str(Path(self.tmp.name) / "sys"),
                           pid_dir=str(pid_dir), proc_dir=str(proc_dir))
            kill.assert_called_once()
        with __import__("sqlite3").connect(self.db) as conn:
            ended = conn.execute("SELECT ended_at FROM vpn_sessions WHERE iface='ppp10'").fetchone()[0]
        self.assertIsNotNone(ended)

    def test_pppd_termination_verifies_process_arguments(self):
        pid_dir = Path(self.tmp.name) / "run"
        proc_dir = Path(self.tmp.name) / "proc"
        pid_dir.mkdir()
        (proc_dir / "4321").mkdir(parents=True)
        (pid_dir / "ppp9.pid").write_text("4321")
        cmdline = proc_dir / "4321" / "cmdline"
        cmdline.write_bytes(b"pppd\x00file\x00options.xl2tpd\x00")
        from unittest.mock import patch
        with patch("l2tp_engine.os.kill") as kill:
            self.assertTrue(_terminate_pppd_iface("ppp9", str(pid_dir), str(proc_dir)))
            kill.assert_called_once()
        cmdline.write_bytes(b"not-pppd\x00")
        with patch("l2tp_engine.os.kill") as kill:
            self.assertFalse(_terminate_pppd_iface("ppp9", str(pid_dir), str(proc_dir)))
            kill.assert_not_called()

    def test_disabled_session_disconnect_is_retried_until_pppd_is_found(self):
        import l2tp_engine
        from unittest.mock import patch

        create_account(self.db, self.chap, "x" * 40, "retry_disabled_user")
        sysroot = Path(self.tmp.name) / "sys"
        stats = sysroot / "ppp49" / "statistics"
        stats.mkdir(parents=True)
        (stats / "rx_bytes").write_text("0")
        (stats / "tx_bytes").write_text("0")
        session_up(self.db, str(self.online), "retry_disabled_user", "ppp49",
                   sysfs_dir=str(sysroot))
        set_enabled(self.db, self.chap, "x" * 40, "retry_disabled_user", False)

        pid_dir = Path(self.tmp.name) / "run-retry"
        proc_dir = Path(self.tmp.name) / "proc-retry"
        pid_dir.mkdir()
        proc_dir.mkdir()
        first = poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
            sysfs_dir=str(sysroot), pid_dir=str(pid_dir), proc_dir=str(proc_dir))
        self.assertEqual(first["retried_blocked_sessions"], ["retry_disabled_user"])

        (pid_dir / "ppp49.pid").write_text("55449")
        (proc_dir / "55449").mkdir()
        (proc_dir / "55449" / "cmdline").write_bytes(
            b"pppd\x00file\x00/etc/ppp/options.xl2tpd\x00"
        )
        with patch.object(l2tp_engine.os, "kill") as kill:
            second = poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
                sysfs_dir=str(sysroot), pid_dir=str(pid_dir), proc_dir=str(proc_dir))
        self.assertEqual(second["retried_blocked_sessions"], ["retry_disabled_user"])
        kill.assert_called_once()

    def test_quota_exhaustion_disconnects_matching_pppd_process(self):
        create_account(self.db, self.chap, "x" * 40, "disconnect_quota", quota_bytes=1)
        iface = Path(self.tmp.name) / "sys" / "ppp20" / "statistics"
        iface.mkdir(parents=True)
        (iface / "rx_bytes").write_text("0")
        (iface / "tx_bytes").write_text("0")
        sysfs = str(Path(self.tmp.name) / "sys")
        session_up(self.db, str(self.online), "disconnect_quota", "ppp20",
                   sysfs_dir=sysfs, pid_dir=self.tmp.name)
        (iface / "rx_bytes").write_text("2")
        pid_dir = Path(self.tmp.name) / "run"
        proc_dir = Path(self.tmp.name) / "proc"
        pid_dir.mkdir()
        (pid_dir / "ppp20.pid").write_text("54321")
        (proc_dir / "54321").mkdir(parents=True)
        (proc_dir / "54321" / "cmdline").write_bytes(b"pppd\x00file\x00options.xl2tpd\x00")

        from unittest.mock import patch
        with patch("l2tp_engine.os.kill") as kill:
            result = poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
                sysfs_dir=sysfs, pid_dir=str(pid_dir), proc_dir=str(proc_dir))
        self.assertEqual(result["disabled_accounts"], ["disconnect_quota"])
        kill.assert_called_once()

    def test_reset_usage_renewal_resets_live_session_counter_baselines(self):
        create_account(self.db, self.chap, "x" * 40, "renew_active_usage", quota_bytes=100)
        sysroot = Path(self.tmp.name) / "sys"
        stats = sysroot / "ppp52" / "statistics"
        stats.mkdir(parents=True)
        rx, tx = stats / "rx_bytes", stats / "tx_bytes"
        rx.write_text("0")
        tx.write_text("0")
        session_up(self.db, str(self.online), "renew_active_usage", "ppp52",
                   sysfs_dir=str(sysroot))
        rx.write_text("40")
        tx.write_text("10")

        renew_account(self.db, "renew_active_usage", add_days=30, quota_bytes=200,
                      reset_usage=True, sysfs_dir=str(sysroot))
        poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
                        sysfs_dir=str(sysroot))
        self.assertEqual(list_accounts(self.db)[0]["used_bytes"], 0)

        rx.write_text("55")
        tx.write_text("20")
        poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
                        sysfs_dir=str(sysroot))
        self.assertEqual(list_accounts(self.db)[0]["used_bytes"], 25)

    def test_poll_does_not_disable_account_renewed_after_stale_quota_snapshot(self):
        import sqlite3
        import l2tp_engine
        from unittest.mock import patch

        create_account(self.db, self.chap, "x" * 40, "renew_during_poll", quota_bytes=100)
        with sqlite3.connect(self.db) as conn:
            conn.execute("UPDATE vpn_accounts SET used_bytes=100 WHERE username='renew_during_poll'")
        original = l2tp_engine.set_enabled

        def renew_before_automatic_disable(db_path, chap_path, secret, username, enabled,
                                           only_if_blocked=False, now=None):
            renew_account(db_path, username, add_days=30, quota_bytes=200, reset_usage=True)
            return original(db_path, chap_path, secret, username, enabled,
                            only_if_blocked=only_if_blocked, now=now)

        with patch.object(l2tp_engine, "set_enabled", side_effect=renew_before_automatic_disable):
            result = poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
                sysfs_dir=str(Path(self.tmp.name) / "sys"))

        account = list_accounts(self.db)[0]
        self.assertEqual(result["disabled_accounts"], [])
        self.assertTrue(account["enabled"])
        self.assertEqual(account["quota_bytes"], 200)
        self.assertEqual(account["used_bytes"], 0)

    def test_zero_expiry_timestamp_is_treated_as_expired(self):
        create_account(self.db, self.chap, "x" * 40, "zero_expiry_user")
        with __import__("sqlite3").connect(self.db) as conn:
            conn.execute("UPDATE vpn_accounts SET expires_at=0 WHERE username='zero_expiry_user'")
        with self.assertRaisesRegex(L2TPError, "expired"):
            session_up(self.db, str(self.online), "zero_expiry_user", "ppp47",
                       sysfs_dir=str(Path(self.tmp.name) / "sys"),
                       pid_dir=str(Path(self.tmp.name) / "no-pids"),
                       proc_dir=str(Path(self.tmp.name) / "no-proc"))
        with __import__("sqlite3").connect(self.db) as conn:
            conn.execute("UPDATE vpn_accounts SET enabled=1 WHERE username='zero_expiry_user'")
        result = poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
            sysfs_dir=str(Path(self.tmp.name) / "sys"), now=1)
        self.assertEqual(result["disabled_accounts"], ["zero_expiry_user"])
        self.assertFalse(list_accounts(self.db)[0]["enabled"])

    def test_expired_account_is_disabled_and_active_session_terminated(self):
        create_account(self.db, self.chap, "x" * 40, "expired_user")
        iface = Path(self.tmp.name) / "sys" / "ppp21" / "statistics"
        iface.mkdir(parents=True)
        (iface / "rx_bytes").write_text("0")
        (iface / "tx_bytes").write_text("0")
        sysfs = str(Path(self.tmp.name) / "sys")
        session_up(self.db, str(self.online), "expired_user", "ppp21",
                   sysfs_dir=sysfs, pid_dir=self.tmp.name)
        pid_dir = Path(self.tmp.name) / "run"
        proc_dir = Path(self.tmp.name) / "proc"
        pid_dir.mkdir()
        (pid_dir / "ppp21.pid").write_text("54322")
        (proc_dir / "54322").mkdir(parents=True)
        (proc_dir / "54322" / "cmdline").write_bytes(b"pppd\x00file\x00options.xl2tpd\x00")
        with __import__("sqlite3").connect(self.db) as conn:
            conn.execute("UPDATE vpn_accounts SET expires_at=1 WHERE username='expired_user'")

        from unittest.mock import patch
        with patch("l2tp_engine.os.kill") as kill:
            result = poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
                sysfs_dir=sysfs, pid_dir=str(pid_dir), proc_dir=str(proc_dir), now=2)
        self.assertEqual(result["disabled_accounts"], ["expired_user"])
        self.assertFalse(list_accounts(self.db)[0]["enabled"])
        kill.assert_called_once()

    def test_disable_race_during_session_start_fails_closed(self):
        create_account(self.db, self.chap, "x" * 40, "race_user")
        iface = Path(self.tmp.name) / "sys" / "ppp41" / "statistics"
        iface.mkdir(parents=True)
        (iface / "rx_bytes").write_text("0")
        (iface / "tx_bytes").write_text("0")
        pid_dir = Path(self.tmp.name) / "run-race"
        proc_dir = Path(self.tmp.name) / "proc-race"
        pid_dir.mkdir()
        (pid_dir / "ppp41.pid").write_text("55441")
        (proc_dir / "55441").mkdir(parents=True)
        (proc_dir / "55441" / "cmdline").write_bytes(
            b"pppd\x00file\x00options.xl2tpd\x00"
        )

        from unittest.mock import patch
        from pathlib import Path as PathType
        original_write_text = PathType.write_text
        disabled = {"done": False}

        def write_then_disable(path, *args, **kwargs):
            result = original_write_text(path, *args, **kwargs)
            if str(path).endswith("ppp41.tmp") and not disabled["done"]:
                disabled["done"] = True
                set_enabled(self.db, self.chap, "x" * 40, "race_user", False)
            return result

        with patch("pathlib.Path.write_text", new=write_then_disable), \
             patch("l2tp_engine.os.kill") as kill:
            with self.assertRaisesRegex(L2TPError, "disabled during session"):
                session_up(self.db, str(self.online), "race_user", "ppp41",
                           sysfs_dir=str(Path(self.tmp.name) / "sys"),
                           pid_dir=str(pid_dir), proc_dir=str(proc_dir))
            kill.assert_called_once()

        self.assertFalse((self.online / "ppp41").exists())
        with __import__("sqlite3").connect(self.db) as conn:
            ended = conn.execute(
                "SELECT ended_at FROM vpn_sessions WHERE iface='ppp41'"
            ).fetchone()[0]
        self.assertIsNotNone(ended)

    def test_disconnect_uses_database_when_online_marker_is_missing(self):
        from l2tp_engine import disconnect_user
        create_account(self.db, self.chap, "x" * 40, "markerless_user")
        sysroot = Path(self.tmp.name) / "sys"
        stats = sysroot / "ppp42" / "statistics"
        stats.mkdir(parents=True)
        (stats / "rx_bytes").write_text("0")
        (stats / "tx_bytes").write_text("0")
        session_up(self.db, str(self.online), "markerless_user", "ppp42",
                   sysfs_dir=str(sysroot))
        (self.online / "ppp42").unlink()
        pid_dir = Path(self.tmp.name) / "run-markerless"
        proc_dir = Path(self.tmp.name) / "proc-markerless"
        pid_dir.mkdir()
        (pid_dir / "ppp42.pid").write_text("55442")
        (proc_dir / "55442").mkdir(parents=True)
        (proc_dir / "55442" / "cmdline").write_bytes(
            b"pppd\x00file\x00/etc/ppp/options.xl2tpd\x00"
        )
        from unittest.mock import patch
        with patch("l2tp_engine.os.kill") as kill:
            stopped = disconnect_user(str(self.online), "markerless_user",
                pid_dir=str(pid_dir), proc_dir=str(proc_dir), db_path=self.db)
        self.assertEqual(stopped, ["ppp42"])
        kill.assert_called_once()

    def test_deleted_username_cannot_be_reused_until_old_session_ends(self):
        create_account(self.db, self.chap, "x" * 40, "reused_after_delete")
        sysroot = Path(self.tmp.name) / "sys"
        stats = sysroot / "ppp50" / "statistics"
        stats.mkdir(parents=True)
        rx, tx = stats / "rx_bytes", stats / "tx_bytes"
        rx.write_text("0")
        tx.write_text("0")
        session_up(self.db, str(self.online), "reused_after_delete", "ppp50",
                   sysfs_dir=str(sysroot))
        delete_account(self.db, self.chap, "reused_after_delete")
        with self.assertRaisesRegex(L2TPError, "still disconnecting"):
            create_account(self.db, self.chap, "x" * 40, "reused_after_delete")
        rx.write_text("25")
        tx.write_text("50")
        session_down(self.db, str(self.online), "ppp50", sysfs_dir=str(sysroot), username="reused_after_delete")
        recreated = create_account(self.db, self.chap, "x" * 40, "reused_after_delete")
        self.assertEqual(recreated["username"], "reused_after_delete")

    def test_delete_keeps_session_history_for_final_accounting(self):
        create_account(self.db, self.chap, "x" * 40, "history_delete_user")
        sysroot = Path(self.tmp.name) / "sys"
        stats = sysroot / "ppp43" / "statistics"
        stats.mkdir(parents=True)
        (stats / "rx_bytes").write_text("0")
        (stats / "tx_bytes").write_text("0")
        session_up(self.db, str(self.online), "history_delete_user", "ppp43",
                   sysfs_dir=str(sysroot))
        delete_account(self.db, self.chap, "history_delete_user")
        with __import__("sqlite3").connect(self.db) as conn:
            row = conn.execute(
                "SELECT username,ended_at FROM vpn_sessions WHERE iface='ppp43'"
            ).fetchone()
        self.assertEqual(row[0], "history_delete_user")
        self.assertIsNone(row[1])

    def test_reused_ppp_interface_keeps_prior_session_history(self):
        create_account(self.db, self.chap, "x" * 40, "first_iface_user")
        create_account(self.db, self.chap, "x" * 40, "second_iface_user")
        sysroot = Path(self.tmp.name) / "sys"
        stats = sysroot / "ppp45" / "statistics"
        stats.mkdir(parents=True)
        rx, tx = stats / "rx_bytes", stats / "tx_bytes"
        rx.write_text("0")
        tx.write_text("0")
        session_up(self.db, str(self.online), "first_iface_user", "ppp45",
                   sysfs_dir=str(sysroot))
        rx.write_text("10")
        tx.write_text("20")
        poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
                        sysfs_dir=str(sysroot))
        # A new PPP process reuses ppp45 and its counters start over.
        rx.write_text("2")
        tx.write_text("3")
        session_up(self.db, str(self.online), "second_iface_user", "ppp45",
                   sysfs_dir=str(sysroot))
        with __import__("sqlite3").connect(self.db) as conn:
            rows = conn.execute(
                "SELECT username,ended_at,rx_bytes,tx_bytes FROM vpn_sessions WHERE iface='ppp45' ORDER BY id"
            ).fetchall()
            used = conn.execute(
                "SELECT used_bytes FROM vpn_accounts WHERE username='first_iface_user'"
            ).fetchone()[0]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][0], "first_iface_user")
        self.assertIsNotNone(rows[0][1])
        self.assertEqual((rows[0][2], rows[0][3]), (10, 20))
        self.assertEqual(used, 30)
        self.assertEqual(rows[1][0], "second_iface_user")
        self.assertIsNone(rows[1][1])

    def test_reused_interface_is_finalized_even_when_new_peer_is_rejected(self):
        create_account(self.db, self.chap, "x" * 40, "previous_valid_user")
        sysroot = Path(self.tmp.name) / "sys"
        stats = sysroot / "ppp46" / "statistics"
        stats.mkdir(parents=True)
        rx, tx = stats / "rx_bytes", stats / "tx_bytes"
        rx.write_text("0")
        tx.write_text("0")
        session_up(self.db, str(self.online), "previous_valid_user", "ppp46",
                   sysfs_dir=str(sysroot))
        rx.write_text("12")
        tx.write_text("34")
        poll_accounting(self.db, self.chap, str(self.online), "x" * 40,
                        sysfs_dir=str(sysroot))
        # Counters now belong to the rejected replacement PPP process.
        rx.write_text("1")
        tx.write_text("2")

        with self.assertRaisesRegex(L2TPError, "missing or disabled"):
            session_up(self.db, str(self.online), "deleted_or_unknown_user", "ppp46",
                       sysfs_dir=str(sysroot),
                       pid_dir=str(Path(self.tmp.name) / "no-pids"),
                       proc_dir=str(Path(self.tmp.name) / "no-proc"))

        with __import__("sqlite3").connect(self.db) as conn:
            rows = conn.execute(
                "SELECT username,ended_at,rx_bytes,tx_bytes FROM vpn_sessions WHERE iface='ppp46' ORDER BY id"
            ).fetchall()
            used = conn.execute(
                "SELECT used_bytes FROM vpn_accounts WHERE username='previous_valid_user'"
            ).fetchone()[0]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], "previous_valid_user")
        self.assertIsNotNone(rows[0][1])
        self.assertEqual((rows[0][2], rows[0][3]), (12, 34))
        self.assertEqual(used, 46)
        self.assertFalse((self.online / "ppp46").exists())

    def test_legacy_unique_interface_schema_is_migrated(self):
        import sqlite3
        legacy_db = str(Path(self.tmp.name) / "legacy.sqlite")
        with sqlite3.connect(legacy_db) as conn:
            conn.execute("""CREATE TABLE vpn_sessions(
                id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
                iface TEXT NOT NULL UNIQUE, remote_ip TEXT, started_at INTEGER NOT NULL,
                ended_at INTEGER, rx_bytes INTEGER NOT NULL DEFAULT 0,
                tx_bytes INTEGER NOT NULL DEFAULT 0
            )""")
            conn.execute(
                "INSERT INTO vpn_sessions(username,iface,started_at,ended_at) VALUES('old','ppp9',1,2)"
            )
        init_schema(legacy_db)
        with sqlite3.connect(legacy_db) as conn:
            conn.execute(
                "INSERT INTO vpn_sessions(username,iface,started_at) VALUES('new','ppp9',3)"
            )
            count = conn.execute(
                "SELECT COUNT(*) FROM vpn_sessions WHERE iface='ppp9'"
            ).fetchone()[0]
        self.assertEqual(count, 2)

    def test_active_sessions_require_a_live_ppp_interface(self):
        create_account(self.db, self.chap, "x" * 40, "live_state_user")
        sysroot = Path(self.tmp.name) / "sys"
        stats = sysroot / "ppp44" / "statistics"
        stats.mkdir(parents=True)
        (stats / "rx_bytes").write_text("0")
        (stats / "tx_bytes").write_text("0")
        session_up(self.db, str(self.online), "live_state_user", "ppp44",
                   sysfs_dir=str(sysroot))
        rows = active_sessions(self.db, str(sysroot))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["username"], "live_state_user")
        import shutil
        shutil.rmtree(sysroot / "ppp44")
        self.assertEqual(active_sessions(self.db, str(sysroot)), [])

    def test_online_hook_file_parser(self):
        (self.online / "ppp0").write_text("customer_5 192.0.2.10 ppp0 2026-12-14 10:00:00\n")
        result = online_accounts(self.online)
        self.assertEqual(result[0]["username"], "customer_5")
        self.assertEqual(result[0]["iface"], "ppp0")


    def test_chap_file_is_restored_when_database_commit_fails(self):
        import sqlite3
        from unittest.mock import patch
        import l2tp_engine

        real_connect = l2tp_engine.connect

        def failing_commit_connection(db_path):
            raw = real_connect(db_path)

            class FailingCommit:
                def __enter__(self):
                    return self

                def __getattr__(self, name):
                    return getattr(raw, name)

                def __exit__(self, exc_type, exc, tb):
                    raw.rollback()
                    raw.close()
                    if exc_type is None:
                        raise sqlite3.OperationalError("forced commit failure")
                    return False

            return FailingCommit()

        # Account creation must not leave an orphaned CHAP credential.
        before = Path(self.chap).read_text()
        with patch.object(l2tp_engine, "connect", side_effect=failing_commit_connection):
            with self.assertRaisesRegex(sqlite3.OperationalError, "forced commit"):
                create_account(self.db, self.chap, "x" * 40, "commit_create")
        self.assertEqual(Path(self.chap).read_text(), before)
        self.assertEqual(list_accounts(self.db), [])

        # Disabling must restore the credential if its DB transaction cannot commit.
        create_account(self.db, self.chap, "x" * 40, "commit_disable")
        before = Path(self.chap).read_text()
        with patch.object(l2tp_engine, "connect", side_effect=failing_commit_connection):
            with self.assertRaisesRegex(sqlite3.OperationalError, "forced commit"):
                set_enabled(self.db, self.chap, "x" * 40, "commit_disable", False)
        self.assertEqual(Path(self.chap).read_text(), before)
        self.assertTrue(next(x for x in list_accounts(self.db)
                             if x["username"] == "commit_disable")["enabled"])

        # Deleting must likewise preserve both DB account and CHAP entry.
        with patch.object(l2tp_engine, "connect", side_effect=failing_commit_connection):
            with self.assertRaisesRegex(sqlite3.OperationalError, "forced commit"):
                delete_account(self.db, self.chap, "commit_disable")
        self.assertEqual(Path(self.chap).read_text(), before)
        self.assertTrue(any(x["username"] == "commit_disable" for x in list_accounts(self.db)))


    def test_down_hook_without_peer_identity_leaves_session_and_marker_untouched(self):
        create_account(self.db, self.chap, "x" * 40, "identity_required_user")
        sysroot = Path(self.tmp.name) / "sys-no-peer"
        stats = sysroot / "ppp55" / "statistics"
        stats.mkdir(parents=True)
        (stats / "rx_bytes").write_text("0")
        (stats / "tx_bytes").write_text("0")
        session_up(self.db, str(self.online), "identity_required_user", "ppp55",
                   sysfs_dir=str(sysroot))

        session_down(self.db, str(self.online), "ppp55", sysfs_dir=str(sysroot))
        with __import__("sqlite3").connect(self.db) as conn:
            ended = conn.execute(
                "SELECT ended_at FROM vpn_sessions WHERE iface='ppp55'"
            ).fetchone()[0]
        self.assertIsNone(ended)
        self.assertTrue((self.online / "ppp55").exists())

    def test_delayed_down_hook_for_same_username_cannot_close_reused_interface(self):
        create_account(self.db, self.chap, "x" * 40, "same_peer")
        sysroot = Path(self.tmp.name) / "sys-same-peer"
        stats = sysroot / "ppp57" / "statistics"
        stats.mkdir(parents=True)
        rx, tx = stats / "rx_bytes", stats / "tx_bytes"
        rx.write_text("0")
        tx.write_text("0")
        session_up(self.db, str(self.online), "same_peer", "ppp57",
                   sysfs_dir=str(sysroot), pppd_pid=61001)
        rx.write_text("1")
        tx.write_text("2")
        session_up(self.db, str(self.online), "same_peer", "ppp57",
                   sysfs_dir=str(sysroot), pppd_pid=61002)

        session_down(self.db, str(self.online), "ppp57", sysfs_dir=str(sysroot),
                     username="same_peer", pppd_pid=61001)
        with __import__("sqlite3").connect(self.db) as conn:
            active = conn.execute(
                "SELECT username,ended_at,ppp_pid FROM vpn_sessions WHERE iface='ppp57' AND ended_at IS NULL"
            ).fetchone()
        self.assertEqual(active[0], "same_peer")
        self.assertIsNone(active[1])
        self.assertEqual(active[2], 61002)
        self.assertTrue((self.online / "ppp57").exists())

        session_down(self.db, str(self.online), "ppp57", sysfs_dir=str(sysroot),
                     username="same_peer", pppd_pid=61002)
        with __import__("sqlite3").connect(self.db) as conn:
            ended = conn.execute(
                "SELECT ended_at FROM vpn_sessions WHERE iface='ppp57' AND ppp_pid=61002"
            ).fetchone()[0]
        self.assertIsNotNone(ended)
        self.assertFalse((self.online / "ppp57").exists())

    def test_delayed_old_peer_down_hook_cannot_close_reused_interface(self):
        create_account(self.db, self.chap, "x" * 40, "old_peer")
        create_account(self.db, self.chap, "x" * 40, "new_peer")
        sysroot = Path(self.tmp.name) / "sys-reused-down"
        stats = sysroot / "ppp56" / "statistics"
        stats.mkdir(parents=True)
        rx, tx = stats / "rx_bytes", stats / "tx_bytes"
        rx.write_text("0")
        tx.write_text("0")
        session_up(self.db, str(self.online), "old_peer", "ppp56",
                   sysfs_dir=str(sysroot))
        rx.write_text("7")
        tx.write_text("9")
        # A new pppd process gets the same Linux interface name and resets counters.
        rx.write_text("1")
        tx.write_text("2")
        session_up(self.db, str(self.online), "new_peer", "ppp56",
                   sysfs_dir=str(sysroot))

        session_down(self.db, str(self.online), "ppp56",
                     sysfs_dir=str(sysroot), username="old_peer")
        with __import__("sqlite3").connect(self.db) as conn:
            active = conn.execute(
                "SELECT username,ended_at FROM vpn_sessions WHERE iface='ppp56' AND ended_at IS NULL"
            ).fetchone()
        self.assertEqual(active[0], "new_peer")
        self.assertIsNone(active[1])
        self.assertTrue((self.online / "ppp56").exists())

        session_down(self.db, str(self.online), "ppp56",
                     sysfs_dir=str(sysroot), username="new_peer")
        with __import__("sqlite3").connect(self.db) as conn:
            ended = conn.execute(
                "SELECT ended_at FROM vpn_sessions WHERE iface='ppp56' AND username='new_peer'"
            ).fetchone()[0]
        self.assertIsNotNone(ended)
        self.assertFalse((self.online / "ppp56").exists())


if __name__ == "__main__":
    unittest.main()

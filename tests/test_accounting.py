import os
import sys
import unittest
import sqlite3
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

import accounting


class AccountingHookTests(unittest.TestCase):
    def run_action(self, action, env):
        with patch.object(accounting, "DB", "/tmp/multix-accounting-hook-test.sqlite3"), \
             patch.object(accounting.l2tp_engine, "init_schema") as init_schema, \
             patch.object(accounting.l2tp_engine, "session_up") as session_up, \
             patch.object(accounting.l2tp_engine, "session_down") as session_down, \
             patch.object(accounting.l2tp_engine, "_pppd_pid_for_iface", return_value=2345), \
             patch.dict(os.environ, env, clear=True), \
             patch.object(sys, "argv", ["accounting.py", action]):
            accounting.main()
        return init_schema, session_up, session_down

    def test_up_hook_accepts_debian_ppp_variables(self):
        _, up, _ = self.run_action("up", {
            "PEERNAME": "client one", "PPP_IFACE": "ppp4", "PPP_REMOTE": "192.0.2.4"
        })
        up.assert_called_once_with('/tmp/multix-accounting-hook-test.sqlite3', accounting.ONLINE,
                                   "client one", "ppp4", "192.0.2.4", pppd_pid=2345)

    def test_up_hook_falls_back_to_native_pppd_variables(self):
        _, up, _ = self.run_action("up", {
            "PEERNAME": "client-two", "IFNAME": "ppp5", "IPREMOTE": "192.0.2.5"
        })
        up.assert_called_once_with('/tmp/multix-accounting-hook-test.sqlite3', accounting.ONLINE,
                                   "client-two", "ppp5", "192.0.2.5", pppd_pid=2345)

    def test_hook_pid_wins_over_reused_interface_pid_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pid_dir = root / "run"
            proc_dir = root / "proc"
            pid_dir.mkdir()
            (pid_dir / "ppp48.pid").write_text("8766")
            for pid in ("8765", "8766"):
                (proc_dir / pid).mkdir(parents=True)
                (proc_dir / pid / "cmdline").write_bytes(
                    b"/usr/sbin/pppd\\x00file\\x00/etc/ppp/options.xl2tpd\\x00"
                )
            self.assertEqual(
                accounting.l2tp_engine._pppd_pid_for_iface(
                    "ppp48", str(pid_dir), str(proc_dir), "8765"
                ),
                8765,
            )
            self.assertIsNone(
                accounting.l2tp_engine._pppd_pid_for_iface(
                    "ppp48", str(pid_dir), str(proc_dir), "9999"
                )
            )

    def test_up_hook_uses_verified_pid_file_not_wrapper_ppid(self):
        with patch.object(accounting.l2tp_engine, "_pppd_pid_for_iface", return_value=4321) as pid_lookup, \
             patch.object(accounting.l2tp_engine, "session_up") as up, \
             patch.object(accounting.l2tp_engine, "init_schema"), \
             patch.dict(os.environ, {"PEERNAME": "client", "IFNAME": "ppp44",
                                     "PPPD_PID": "9999"}, clear=True), \
             patch.object(sys, "argv", ["accounting.py", "up"]):
            accounting.main()
        pid_lookup.assert_called_once_with("ppp44", accounting.PPP_PID_DIR, accounting.PROC_DIR, "9999")
        up.assert_called_once_with(accounting.DB, accounting.ONLINE, "client", "ppp44", "",
                                   pppd_pid=4321)

    def test_pppd_pid_fallback_requires_matching_live_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proc = root / "proc"
            (proc / "8765").mkdir(parents=True)
            (proc / "8765" / "cmdline").write_bytes(
                b"/usr/sbin/pppd\x00file\x00/etc/ppp/options.xl2tpd\x00"
            )
            self.assertEqual(
                accounting.l2tp_engine._pppd_pid_for_iface(
                    "ppp47", str(root / "missing-pids"), str(proc), "8765"
                ),
                8765,
            )
            (proc / "8766").mkdir()
            (proc / "8766" / "cmdline").write_bytes(
                b"/usr/sbin/pppd\x00file\x00/etc/ppp/options.other\x00"
            )
            self.assertIsNone(
                accounting.l2tp_engine._pppd_pid_for_iface(
                    "ppp47", str(root / "missing-pids"), str(proc), "8766"
                )
            )

    def test_up_hook_uses_verified_pppd_pid_when_pid_file_is_missing(self):
        with patch.object(accounting.l2tp_engine, "_pppd_pid_for_iface", return_value=7654) as pid_lookup, \
             patch.object(accounting.l2tp_engine, "session_up") as up, \
             patch.object(accounting.l2tp_engine, "init_schema"), \
             patch.dict(os.environ, {"PEERNAME": "client", "IFNAME": "ppp46", "PPPD_PID": "7654"}, clear=True), \
             patch.object(sys, "argv", ["accounting.py", "up"]):
            accounting.main()
        pid_lookup.assert_called_once_with("ppp46", accounting.PPP_PID_DIR, accounting.PROC_DIR, "7654")
        up.assert_called_once_with(accounting.DB, accounting.ONLINE, "client", "ppp46", "",
                                   pppd_pid=7654)

    def test_down_hook_uses_verified_pid_file_not_wrapper_ppid(self):
        with patch.object(accounting.l2tp_engine, "_pppd_pid_for_iface", return_value=4322) as pid_lookup, \
             patch.object(accounting.l2tp_engine, "session_down") as down, \
             patch.object(accounting.l2tp_engine, "init_schema"), \
             patch.dict(os.environ, {"PEERNAME": "client", "IFNAME": "ppp45",
                                     "PPPD_PID": "9999"}, clear=True), \
             patch.object(sys, "argv", ["accounting.py", "down"]):
            accounting.main()
        pid_lookup.assert_called_once_with("ppp45", accounting.PPP_PID_DIR, accounting.PROC_DIR, "9999")
        down.assert_called_once_with(accounting.DB, accounting.ONLINE, "ppp45",
                                     username="client", pppd_pid=4322)

    def test_up_hook_terminates_pppd_when_schema_initialization_fails(self):
        with patch.object(accounting.l2tp_engine, "_pppd_pid_for_iface", return_value=4321), \
             patch.object(accounting.l2tp_engine, "init_schema", \
                          side_effect=RuntimeError("database unavailable")), \
             patch.object(accounting.l2tp_engine, "_terminate_pppd_iface") as terminate, \
             patch.dict(os.environ, {"PEERNAME": "broken_db_user", "IFNAME": "ppp11"}, clear=True), \
             patch.object(sys, "argv", ["accounting.py", "up"]):
            with self.assertRaisesRegex(RuntimeError, "database unavailable"):
                accounting.main()
        terminate.assert_called_once_with("ppp11", accounting.PPP_PID_DIR, accounting.PROC_DIR, 4321)

    def test_up_hook_fails_closed_without_verified_pppd_pid(self):
        with patch.object(accounting.l2tp_engine, "_pppd_pid_for_iface", return_value=None), \
             patch.object(accounting.l2tp_engine, "_terminate_pppd_iface") as terminate, \
             patch.dict(os.environ, {"PEERNAME": "client", "IFNAME": "ppp12"}, clear=True), \
             patch.object(sys, "argv", ["accounting.py", "up"]):
            with self.assertRaisesRegex(SystemExit, "cannot verify"):
                accounting.main()
        terminate.assert_called_once_with("ppp12", accounting.PPP_PID_DIR, accounting.PROC_DIR, None)

    def test_down_hook_defers_cleanup_without_verified_pppd_pid(self):
        with patch.object(accounting.l2tp_engine, "_pppd_pid_for_iface", return_value=None), \
             patch.object(accounting.l2tp_engine, "session_down") as down, \
             patch.dict(os.environ, {"PEERNAME": "client", "IFNAME": "ppp13"}, clear=True), \
             patch.object(sys, "argv", ["accounting.py", "down"]):
            accounting.main()
        down.assert_not_called()

    def test_up_hook_rejects_missing_authenticated_peer(self):
        with patch.object(accounting.l2tp_engine, "_terminate_pppd_iface") as terminate:
            with self.assertRaisesRegex(SystemExit, "authenticated peer name"):
                self.run_action("up", {"PPP_IFACE": "ppp6", "PPP_REMOTE": "192.0.2.6"})
        terminate.assert_called_once_with("ppp6", accounting.PPP_PID_DIR, accounting.PROC_DIR, None)

    def test_down_hook_falls_back_to_native_interface_variable(self):
        _, _, down = self.run_action("down", {"IFNAME": "ppp7"})
        down.assert_called_once_with('/tmp/multix-accounting-hook-test.sqlite3', accounting.ONLINE, "ppp7", username=None, pppd_pid=2345)

    def test_down_hook_passes_authenticated_peer_identity(self):
        _, _, down = self.run_action("down", {"IFNAME": "ppp8", "PEERNAME": "client eight"})
        down.assert_called_once_with('/tmp/multix-accounting-hook-test.sqlite3',
                                     accounting.ONLINE, "ppp8", username="client eight", pppd_pid=2345)

    def test_installed_ppp_hook_wrappers_run_full_accounting_lifecycle(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "multi-x.sqlite3")
            chap = str(Path(tmp) / "chap-secrets")
            online = Path(tmp) / "online"
            online.mkdir()
            Path(chap).write_text("# test users\\n", encoding="utf-8")
            accounting.l2tp_engine.init_schema(db)
            accounting.l2tp_engine.create_account(db, chap, "s" * 48, "hook_lifecycle_user")

            env = os.environ.copy()
            pid_dir = Path(tmp) / "pids"
            proc_dir = Path(tmp) / "proc"
            pid_dir.mkdir()
            (proc_dir / "777").mkdir(parents=True)
            (pid_dir / "ppp77.pid").write_text("777\n")
            (proc_dir / "777" / "cmdline").write_bytes(
                b"/usr/sbin/pppd\x00file\x00/etc/ppp/options.xl2tpd\x00"
            )
            env.update({
                "MULTIX_PPP_PID_DIR": str(pid_dir),
                "MULTIX_PROC_DIR": str(proc_dir),
                "MULTIX_HOME": str(root),
                "MULTIX_DB": db,
                "MULTIX_CHAP_SECRETS": chap,
                "MULTIX_ONLINE_DIR": str(online),
                "PEERNAME": "hook_lifecycle_user",
                "IFNAME": "ppp77",
                "IPREMOTE": "192.0.2.77",
            })
            up = subprocess.run(["/bin/sh", str(root / "scripts/multix-ppp-up")],
                                env=env, capture_output=True, text=True)
            self.assertEqual(up.returncode, 0, up.stderr)
            self.assertTrue((online / "ppp77").exists())

            with sqlite3.connect(db) as conn:
                active = conn.execute(
                    "SELECT username,ended_at FROM vpn_sessions WHERE iface='ppp77'"
                ).fetchone()
            self.assertEqual(active[0], "hook_lifecycle_user")
            self.assertIsNone(active[1])

            down = subprocess.run(["/bin/sh", str(root / "scripts/multix-ppp-down")],
                                  env=env, capture_output=True, text=True)
            self.assertEqual(down.returncode, 0, down.stderr)
            self.assertFalse((online / "ppp77").exists())
            with sqlite3.connect(db) as conn:
                ended = conn.execute(
                    "SELECT ended_at FROM vpn_sessions WHERE iface='ppp77'"
                ).fetchone()[0]
            self.assertIsNotNone(ended)

    def test_down_hook_rejects_missing_interface(self):
        with self.assertRaisesRegex(SystemExit, "missing interface name"):
            self.run_action("down", {})


if __name__ == "__main__":
    unittest.main()

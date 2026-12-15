import os
import sys
import unittest
from unittest.mock import patch

import accounting


class AccountingHookTests(unittest.TestCase):
    def run_action(self, action, env):
        with patch.object(accounting, "DB", "/tmp/multix-accounting-hook-test.sqlite3"), \
             patch.object(accounting.l2tp_engine, "init_schema") as init_schema, \
             patch.object(accounting.l2tp_engine, "session_up") as session_up, \
             patch.object(accounting.l2tp_engine, "session_down") as session_down, \
             patch.dict(os.environ, env, clear=True), \
             patch.object(sys, "argv", ["accounting.py", action]):
            accounting.main()
        return init_schema, session_up, session_down

    def test_up_hook_accepts_debian_ppp_variables(self):
        _, up, _ = self.run_action("up", {
            "PEERNAME": "client one", "PPP_IFACE": "ppp4", "PPP_REMOTE": "192.0.2.4"
        })
        up.assert_called_once_with('/tmp/multix-accounting-hook-test.sqlite3', accounting.ONLINE,
                                   "client one", "ppp4", "192.0.2.4")

    def test_up_hook_falls_back_to_native_pppd_variables(self):
        _, up, _ = self.run_action("up", {
            "PEERNAME": "client-two", "IFNAME": "ppp5", "IPREMOTE": "192.0.2.5"
        })
        up.assert_called_once_with('/tmp/multix-accounting-hook-test.sqlite3', accounting.ONLINE,
                                   "client-two", "ppp5", "192.0.2.5")

    def test_up_hook_terminates_pppd_when_schema_initialization_fails(self):
        with patch.object(accounting.l2tp_engine, "init_schema",
                          side_effect=RuntimeError("database unavailable")), \\
             patch.object(accounting.l2tp_engine, "_terminate_pppd_iface") as terminate, \\
             patch.dict(os.environ, {"PEERNAME": "broken_db_user", "IFNAME": "ppp11"}, clear=True), \\
             patch.object(sys, "argv", ["accounting.py", "up"]):
            with self.assertRaisesRegex(RuntimeError, "database unavailable"):
                accounting.main()
        terminate.assert_called_once_with("ppp11")

    def test_up_hook_rejects_missing_authenticated_peer(self):
        with patch.object(accounting.l2tp_engine, "_terminate_pppd_iface") as terminate:
            with self.assertRaisesRegex(SystemExit, "authenticated peer name"):
                self.run_action("up", {"PPP_IFACE": "ppp6", "PPP_REMOTE": "192.0.2.6"})
        terminate.assert_called_once_with("ppp6")

    def test_down_hook_falls_back_to_native_interface_variable(self):
        _, _, down = self.run_action("down", {"IFNAME": "ppp7"})
        down.assert_called_once_with('/tmp/multix-accounting-hook-test.sqlite3', accounting.ONLINE, "ppp7", username=None)

    def test_down_hook_passes_authenticated_peer_identity(self):
        _, _, down = self.run_action("down", {"IFNAME": "ppp8", "PEERNAME": "client eight"})
        down.assert_called_once_with('/tmp/multix-accounting-hook-test.sqlite3',
                                     accounting.ONLINE, "ppp8", username="client eight")

    def test_down_hook_rejects_missing_interface(self):
        with self.assertRaisesRegex(SystemExit, "missing interface name"):
            self.run_action("down", {})


if __name__ == "__main__":
    unittest.main()

import tempfile
import unittest
import shlex
from pathlib import Path

import l2tp_engine
import privileged_engine
import sales_engine


class PrivilegedEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        privileged_engine.DB = str(root / "db.sqlite")
        privileged_engine.CHAP = str(root / "chap-secrets")
        privileged_engine.ONLINE = str(root / "online")
        privileged_engine.SECRET = "test-secret-" + "x" * 40
        Path(privileged_engine.CHAP).write_text("# managed test file\n")
        Path(privileged_engine.ONLINE).mkdir()
        l2tp_engine.init_schema(privileged_engine.DB)
        sales_engine.init_schema(privileged_engine.DB)

    def tearDown(self):
        self.tmp.cleanup()

    def test_custom_l2tp_credentials_support_maximum_pppd_compatible_lengths(self):
        username = "Customer." + "u" * 240
        password = 'P@ss\\word "quoted" ' + "x" * 220
        created = l2tp_engine.create_account(
            privileged_engine.DB, privileged_engine.CHAP,
            privileged_engine.SECRET, username, password=password
        )
        self.assertEqual(created["username"], username)
        self.assertEqual(created["password"], password)
        active = [line for line in Path(privileged_engine.CHAP).read_text().splitlines()
                  if line and not line.startswith("#")]
        fields = shlex.split(active[0])
        self.assertEqual(fields[0], username)
        self.assertEqual(fields[2], password)

    def test_wireguard_key_preparation_is_allowlisted_and_delegated(self):
        from unittest.mock import patch
        expected = {"interface": "mx123", "public_key": "public-only", "key_ready": True}
        with patch.object(privileged_engine.wireguard_runtime, "prepare_tunnel_key", return_value=expected) as prepare:
            result = privileged_engine.dispatch({"action": "wireguard_prepare_key", "interface": "mx123"})
        self.assertEqual(result, expected)
        prepare.assert_called_once_with("mx123")

    def test_only_allowlisted_actions_are_supported(self):
        created = privileged_engine.dispatch({
            "action": "create", "username": "engine_user",
            "expires_at": None, "quota_bytes": None
        })
        self.assertTrue(created["password"])
        disabled = privileged_engine.dispatch({
            "action": "enabled", "username": "engine_user", "enabled": False
        })
        self.assertTrue(disabled["changed"])
        enabled = privileged_engine.dispatch({
            "action": "enabled", "username": "engine_user", "enabled": True
        })
        self.assertTrue(enabled["password"])
        deleted = privileged_engine.dispatch({"action": "delete", "username": "engine_user"})
        self.assertTrue(deleted["deleted"])
        with self.assertRaises(ValueError):
            privileged_engine.dispatch({"action": "run_shell", "command": "id"})

if __name__ == "__main__":
    unittest.main()

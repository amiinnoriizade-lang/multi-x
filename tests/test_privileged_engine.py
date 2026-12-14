import tempfile
import unittest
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

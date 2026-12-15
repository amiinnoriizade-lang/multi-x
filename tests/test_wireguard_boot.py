import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

import wireguard_boot


class WireGuardBootTests(unittest.TestCase):
    def test_boot_restores_only_valid_multix_config_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "mx12.conf").write_text("[Interface]\n")
            (root / "wg0.conf").write_text("[Interface]\n")
            with patch.object(wireguard_boot, "CONFIG_DIR", root), patch.object(
                wireguard_boot.subprocess, "run", return_value=Mock(returncode=0, stdout="", stderr="")
            ) as run:
                wireguard_boot.main()
            run.assert_called_once_with(
                ["wg-quick", "up", str(root / "mx12.conf")],
                text=True, capture_output=True, timeout=60, check=False,
            )

    def test_boot_reports_failed_tunnel_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "mx12.conf").write_text("[Interface]\n")
            with patch.object(wireguard_boot, "CONFIG_DIR", root), patch.object(
                wireguard_boot.subprocess, "run", return_value=Mock(returncode=1, stdout="", stderr="no route")
            ):
                with self.assertRaises(SystemExit):
                    wireguard_boot.main()


if __name__ == "__main__":
    unittest.main()

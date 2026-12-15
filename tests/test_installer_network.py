import re
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = (ROOT / "install.sh").read_text(encoding="utf-8")


def load_preflight():
    match = re.search(
        r"check_l2tp_subnet_is_free\(\)\s*\{\s*python3 - <<'PY'\n(.*?)\nPY",
        INSTALLER,
        re.DOTALL,
    )
    if not match:
        raise AssertionError("L2TP subnet preflight Python block was not found")
    namespace = {}
    body = "\n".join("    " + line for line in match.group(1).splitlines())
    source = "def check_l2tp_subnet_is_free():\n" + body + "\n"
    exec(compile(source, "install.sh:l2tp-subnet-preflight", "exec"), namespace)
    return namespace


class L2TPSubnetPreflightTests(unittest.TestCase):
    def run_preflight(self, routes="", addresses=""):
        def fake_run(command, **kwargs):
            output = routes if "route" in command else addresses
            return SimpleNamespace(returncode=0, stdout=output, stderr="")
        namespace = load_preflight()
        with patch.object(subprocess, "run", side_effect=fake_run):
            namespace["check_l2tp_subnet_is_free"]()

    def test_detects_local_route_with_leading_route_type(self):
        with self.assertRaisesRegex(SystemExit, "overlaps existing IPv4 route"):
            self.run_preflight(routes="local 192.168.42.0/24 dev lo scope host")

    def test_detects_interface_address_after_ip_output_prefix(self):
        with self.assertRaisesRegex(SystemExit, "overlaps existing IPv4 address"):
            self.run_preflight(addresses="2: eth0 inet 192.168.42.10/24 brd 192.168.42.255 scope global eth0")

    def test_detects_openvpn_route_overlap(self):
        with self.assertRaisesRegex(SystemExit, "OpenVPN subnet 10.8.0.0/24 overlaps existing IPv4 route"):
            self.run_preflight(routes="10.8.0.0/24 dev eth0")

    def test_detects_openvpn_interface_address_overlap(self):
        with self.assertRaisesRegex(SystemExit, "OpenVPN subnet 10.8.0.0/24 overlaps existing IPv4 address"):
            self.run_preflight(addresses="2: eth0 inet 10.8.0.10/24 scope global eth0")

    def test_accepts_non_overlapping_routes_and_addresses(self):
        self.run_preflight(
            routes="default via 203.0.113.1 dev eth0\n203.0.113.0/24 dev eth0",
            addresses="2: eth0 inet 203.0.113.10/24 scope global eth0",
        )


if __name__ == "__main__":
    unittest.main()

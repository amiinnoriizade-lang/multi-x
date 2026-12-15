import base64
import unittest

import wireguard_engine as wg


class WireGuardValidationTests(unittest.TestCase):
    def setUp(self):
        self.public = base64.b64encode(b"p" * 32).decode()
        self.private = base64.b64encode(b"k" * 32).decode()
        self.config = {
            "interface": "mx123",
            "peer_endpoint": "vpn.example.net:51820",
            "peer_public_key": self.public,
            "local_address": "10.77.0.1/30",
            "peer_address": "10.77.0.2/30",
            "allowed_ips": ["192.168.50.0/24"],
            "listen_port": 51820,
            "persistent_keepalive": 25,
        }

    def test_valid_config_normalizes_and_renders_without_default_route(self):
        normalized = wg.validate_tunnel(self.config)
        self.assertEqual(normalized["interface"], "mx123")
        rendered = wg.render_config(self.config, self.private)
        self.assertIn("Address = 10.77.0.1/30", rendered)
        self.assertIn("AllowedIPs = 192.168.50.0/24, 10.77.0.2/32", rendered)
        self.assertNotIn("0.0.0.0/0", rendered)

    def test_rejects_default_route(self):
        bad = {**self.config, "allowed_ips": ["0.0.0.0/0"]}
        with self.assertRaises(wg.WireGuardError):
            wg.validate_tunnel(bad)

    def test_rejects_overlapping_routes(self):
        bad = {**self.config, "allowed_ips": ["192.168.0.0/16", "192.168.50.0/24"]}
        with self.assertRaises(wg.WireGuardError):
            wg.validate_tunnel(bad)

    def test_rejects_route_overlapping_tunnel_subnet(self):
        bad = {**self.config, "allowed_ips": ["10.77.0.0/24"]}
        with self.assertRaises(wg.WireGuardError):
            wg.validate_tunnel(bad)

    def test_rejects_bad_endpoint_and_port(self):
        for endpoint in ("host:0", "host:65536", "bad host:51820", "2001:db8::1:51820"):
            with self.subTest(endpoint=endpoint), self.assertRaises(wg.WireGuardError):
                wg.validate_endpoint(endpoint)

    def test_accepts_bracketed_ipv6_endpoint(self):
        self.assertEqual(wg.validate_endpoint("[2001:db8::5]:51820"), "[2001:db8::5]:51820")

    def test_rejects_invalid_keys_and_interface_names(self):
        with self.assertRaises(wg.WireGuardError):
            wg.validate_public_key("not-a-key")
        with self.assertRaises(wg.WireGuardError):
            wg.validate_interface_name("wg0")

    def test_rejects_mismatched_address_families(self):
        bad = {**self.config, "peer_address": "fd77::2/64"}
        with self.assertRaises(wg.WireGuardError):
            wg.validate_tunnel(bad)

    def test_rejects_invalid_private_key(self):
        with self.assertRaises(wg.WireGuardError):
            wg.render_config(self.config, "bad")


if __name__ == "__main__":
    unittest.main()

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

    def test_client_egress_adds_source_policy_without_changing_main_default_route(self):
        data = {**self.config, "traffic_mode": "client_egress", "source_subnet": "10.8.0.0/24"}
        normalized = wg.validate_tunnel(data)
        self.assertEqual(normalized["route_table"], 200123)
        self.assertEqual(normalized["route_priority"], 200123)
        rendered = wg.render_config(data, self.private)
        self.assertIn("Table = off", rendered)
        self.assertIn("AllowedIPs = 192.168.50.0/24, 0.0.0.0/0, 10.77.0.2/32", rendered)
        self.assertIn("ip rule add from 10.8.0.0/24 table 200123 priority 200123", rendered)
        self.assertIn("ip route replace default dev %i table 200123", rendered)
        self.assertNotIn("ip route replace default dev %i", rendered.replace("ip route replace default dev %i table 200123", ""))

    def test_client_egress_rejects_invalid_or_overlapping_source_subnet(self):
        for subnet in ("0.0.0.0/0", "10.77.0.0/30", "not-a-network", "2001:db8::/64"):
            with self.subTest(subnet=subnet), self.assertRaises(wg.WireGuardError):
                wg.validate_tunnel({**self.config, "traffic_mode": "client_egress", "source_subnet": subnet})

    def test_exit_gateway_renders_scoped_forwarding_and_nat_policy(self):
        data = {**self.config, "traffic_mode": "exit_gateway",
                "source_subnet": "192.168.42.0/24", "wan_interface": "ens3", "allowed_ips": []}
        normalized = wg.validate_tunnel(data)
        self.assertEqual(normalized["wan_interface"], "ens3")
        rendered = wg.render_config(data, self.private)
        self.assertIn("AllowedIPs = 192.168.42.0/24, 10.77.0.2/32", rendered)
        self.assertIn("sysctl -w net.ipv4.ip_forward=1", rendered)
        self.assertIn("nft -f /etc/multi-x/wireguard/mx123.nft", rendered)
        policy = wg.render_nft_policy(data)
        self.assertNotIn("\\n", policy)
        self.assertEqual(policy.splitlines()[0], "add table inet mx123")
        self.assertIn('iifname "mx123" oifname "ens3" ip saddr 192.168.42.0/24 accept', policy)
        self.assertIn('ip saddr 192.168.42.0/24 oifname "ens3" masquerade', policy)
        self.assertNotIn("192.168.0.0/16", policy)

    def test_exit_gateway_rejects_invalid_wan_interface(self):
        for wan in ("", "-eth0", "eth0;reboot", "interface-name-too-long"):
            with self.subTest(wan=wan), self.assertRaises(wg.WireGuardError):
                wg.validate_tunnel({**self.config, "traffic_mode": "exit_gateway",
                                    "source_subnet": "192.168.42.0/24", "wan_interface": wan})

    def test_unknown_traffic_mode_is_rejected(self):
        with self.assertRaises(wg.WireGuardError):
            wg.validate_tunnel({**self.config, "traffic_mode": "full_default_route"})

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

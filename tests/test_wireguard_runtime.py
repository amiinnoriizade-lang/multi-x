import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

import wireguard_runtime as runtime


class WireGuardRuntimeTests(unittest.TestCase):
    def test_prepare_key_stores_private_key_and_reuses_public_key(self):
        with tempfile.TemporaryDirectory() as directory:
            calls = []
            def fake_run(args, **kwargs):
                calls.append(args)
                if args == ["wg", "genkey"]:
                    return Mock(returncode=0, stdout="a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=\\n", stderr="")
                if args == ["wg", "pubkey"]:
                    return Mock(returncode=0, stdout="cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=\\n", stderr="")
                raise AssertionError(args)
            with patch.object(runtime, "_require_tools"), patch.object(runtime, "_run", side_effect=fake_run):
                first = runtime.prepare_tunnel_key("mx123", directory)
                second = runtime.prepare_tunnel_key("mx123", directory)
            key_path = Path(directory) / ".mx123.pending.key"
            self.assertEqual(first["public_key"], second["public_key"])
            self.assertEqual(sum(call == ["wg", "genkey"] for call in calls), 1)
            self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn("private_key", first)

    def test_create_consumes_prepared_key_without_regenerating_it(self):
        with tempfile.TemporaryDirectory() as directory:
            pending = Path(directory) / ".mx123.pending.key"
            pending.write_text("a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=\\n")
            pending.chmod(0o600)
            data = {
                "interface": "mx123", "peer_endpoint": "peer.example.net:51820",
                "peer_public_key": "cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=",
                "local_address": "10.77.0.1/30", "peer_address": "10.77.0.2/30",
                "allowed_ips": ["192.168.50.0/24"], "listen_port": 51820,
                "persistent_keepalive": 25,
            }
            def fake_run(args, **kwargs):
                if args[:2] == ["ip", "link"]:
                    return Mock(returncode=1, stdout="", stderr="")
                if args == ["wg", "genkey"]:
                    raise AssertionError("prepared key should be reused")
                if args == ["wg", "pubkey"]:
                    self.assertIn("a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=", kwargs["input_text"])
                    return Mock(returncode=0, stdout="cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=\\n", stderr="")
                return Mock(returncode=0, stdout="", stderr="")
            with patch.object(runtime, "_require_tools"), patch.object(runtime, "_run", side_effect=fake_run):
                runtime.create_tunnel(data, directory)
            self.assertFalse(pending.exists())

    def test_create_generates_private_config_with_restrictive_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            data = {
                "interface": "mx123", "peer_endpoint": "peer.example.net:51820",
                "peer_public_key": "cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=",
                "local_address": "10.77.0.1/30", "peer_address": "10.77.0.2/30",
                "allowed_ips": ["192.168.50.0/24"], "listen_port": 51820,
                "persistent_keepalive": 25,
            }
            def fake_run(args, **kwargs):
                if args[:2] == ["ip", "link"]:
                    return Mock(returncode=1, stdout="", stderr="")
                if args == ["wg", "genkey"]:
                    return Mock(returncode=0, stdout="a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=\n", stderr="")
                if args == ["wg", "pubkey"]:
                    return Mock(returncode=0, stdout="cH" + "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n", stderr="")
                return Mock(returncode=0, stdout="", stderr="")
            with patch.object(runtime, "_require_tools"), patch.object(runtime, "_run", side_effect=fake_run):
                result = runtime.create_tunnel(data, directory)
            config = Path(result["config_path"])
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            self.assertIn("PrivateKey =", config.read_text())
            self.assertEqual(result["status"], "up")

    def test_exit_gateway_persists_private_nft_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            data = {
                "interface": "mx123", "peer_endpoint": "peer.example.net:51820",
                "peer_public_key": "cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=",
                "local_address": "10.77.0.1/30", "peer_address": "10.77.0.2/30",
                "allowed_ips": [], "listen_port": 51820,
                "persistent_keepalive": 25, "traffic_mode": "exit_gateway",
                "source_subnet": "192.168.42.0/24", "wan_interface": "ens3",
            }
            def fake_run(args, **kwargs):
                if args[:2] == ["ip", "link"]:
                    return Mock(returncode=1, stdout="", stderr="")
                if args == ["wg", "genkey"]:
                    return Mock(returncode=0, stdout="a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=\n", stderr="")
                if args == ["wg", "pubkey"]:
                    return Mock(returncode=0, stdout="cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=\n", stderr="")
                return Mock(returncode=0, stdout="", stderr="")
            with patch.object(runtime, "_require_tools"), patch.object(runtime, "_run", side_effect=fake_run):
                runtime.create_tunnel(data, directory)
            nft_path = Path(directory) / "mx123.nft"
            self.assertTrue(nft_path.exists())
            self.assertEqual(nft_path.stat().st_mode & 0o777, 0o600)
            self.assertIn("masquerade", nft_path.read_text())

    def test_exit_gateway_policy_render_failure_removes_staged_config(self):
        with tempfile.TemporaryDirectory() as directory:
            data = {
                "interface": "mx123", "peer_endpoint": "peer.example.net:51820",
                "peer_public_key": "cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=",
                "local_address": "10.77.0.1/30", "peer_address": "10.77.0.2/30",
                "allowed_ips": [], "listen_port": 51820, "persistent_keepalive": 25,
                "traffic_mode": "exit_gateway", "source_subnet": "192.168.42.0/24",
                "wan_interface": "ens3",
            }
            def fake_run(args, **kwargs):
                if args[:2] == ["ip", "link"]:
                    return Mock(returncode=1, stdout="", stderr="")
                if args == ["wg", "genkey"]:
                    return Mock(returncode=0, stdout="a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=\n", stderr="")
                if args == ["wg", "pubkey"]:
                    return Mock(returncode=0, stdout="cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=\n", stderr="")
                return Mock(returncode=0, stdout="", stderr="")
            with patch.object(runtime, "_require_tools"), patch.object(runtime, "_run", side_effect=fake_run), patch.object(
                runtime.config_engine, "render_nft_policy", side_effect=ValueError("invalid policy")
            ):
                with self.assertRaises(ValueError):
                    runtime.create_tunnel(data, directory)
            self.assertFalse((Path(directory) / "mx123.conf").exists())
            self.assertFalse((Path(directory) / "mx123.nft").exists())

    def test_failed_activation_attempts_to_remove_partial_interface(self):
        with tempfile.TemporaryDirectory() as directory:
            data = {
                "interface": "mx123", "peer_endpoint": "peer.example.net:51820",
                "peer_public_key": "cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=",
                "local_address": "10.77.0.1/30", "peer_address": "10.77.0.2/30",
                "allowed_ips": ["192.168.50.0/24"], "listen_port": 51820,
                "persistent_keepalive": 25,
            }
            calls = []
            def fake_run(args, **kwargs):
                calls.append(args)
                if args[:2] == ["ip", "link"]:
                    return Mock(returncode=1, stdout="", stderr="")
                if args == ["wg", "genkey"]:
                    return Mock(returncode=0, stdout="a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=\n", stderr="")
                if args == ["wg", "pubkey"]:
                    return Mock(returncode=0, stdout="cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=\n", stderr="")
                if args[:2] == ["systemctl", "start"]:
                    raise runtime.WireGuardRuntimeError("activation failed")
                return Mock(returncode=0, stdout="", stderr="")
            with patch.object(runtime, "_require_tools"), patch.object(runtime, "_run", side_effect=fake_run):
                with self.assertRaises(runtime.WireGuardRuntimeError):
                    runtime.create_tunnel(data, directory)
            self.assertTrue(any(x[:2] == ["systemctl", "stop"] for x in calls))
            self.assertTrue(any(x[:2] == ["wg-quick", "down"] for x in calls))
            self.assertFalse((Path(directory) / "mx123.conf").exists())

    def test_status_returns_down_for_missing_interface(self):
        with patch.object(runtime, "_require_tools"), patch.object(runtime, "_interface_exists", return_value=False):
            self.assertEqual(runtime.tunnel_status("mx12")["status"], "down")

    def test_delete_removes_config_and_brings_interface_down(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mx12.conf"
            nft_path = Path(directory) / "mx12.nft"
            path.write_text("secret")
            nft_path.write_text("nft rules")
            with patch.object(runtime, "_require_tools"), patch.object(runtime, "_interface_exists", return_value=False), patch.object(runtime, "_run") as run:
                result = runtime.delete_tunnel("mx12", directory)
                self.assertIn(unittest.mock.call(["systemctl", "stop", "multi-x-wireguard@mx12.service"], check=False), run.call_args_list)
                self.assertIn(unittest.mock.call(["nft", "delete", "table", "inet", "mx12"], check=False), run.call_args_list)
            self.assertEqual(result["status"], "deleted")
            self.assertFalse(path.exists())
            self.assertFalse(nft_path.exists())

    def test_invalid_interface_is_rejected_before_commands(self):
        with patch.object(runtime, "_require_tools") as required:
            with self.assertRaises(ValueError):
                runtime.tunnel_status("wg0")
            required.assert_not_called()



    def test_status_distinguishes_recent_peer_handshake_from_interface_up(self):
        import time
        handshake = int(time.time()) - 30
        peer_row = "\t".join([
            "cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=",
            "(none)", "198.51.100.2:51820", "192.168.50.0/24",
            str(handshake), "4096", "8192", "25",
        ])
        dump = "\t".join(["private", "public", "51820", "off"]) + "\n" + peer_row + "\n"
        with patch.object(runtime, "_require_tools"), patch.object(
            runtime, "_interface_exists", return_value=True
        ), patch.object(runtime, "_run", return_value=Mock(returncode=0, stdout=dump, stderr="")):
            status = runtime.tunnel_status("mx123")
        self.assertEqual(status["status"], "up")
        self.assertEqual(status["peer_state"], "connected")
        self.assertEqual(status["peers"][0]["handshake_state"], "recent")
        self.assertLessEqual(status["peers"][0]["handshake_age_seconds"], 180)
        self.assertEqual(status["peers"][0]["rx_bytes"], 4096)
        self.assertEqual(status["peers"][0]["tx_bytes"], 8192)

    def test_status_marks_old_handshake_stale(self):
        import time
        handshake = int(time.time()) - 600
        peer_row = "\t".join([
            "cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=",
            "(none)", "198.51.100.2:51820", "192.168.50.0/24",
            str(handshake), "0", "0", "25",
        ])
        dump = "\t".join(["private", "public", "51820", "off"]) + "\n" + peer_row + "\n"
        with patch.object(runtime, "_require_tools"), patch.object(
            runtime, "_interface_exists", return_value=True
        ), patch.object(runtime, "_run", return_value=Mock(returncode=0, stdout=dump, stderr="")):
            status = runtime.tunnel_status("mx123")
        self.assertEqual(status["status"], "up")
        self.assertEqual(status["peer_state"], "stale")
        self.assertEqual(status["peers"][0]["handshake_state"], "stale")

    def test_status_marks_peer_waiting_when_no_handshake_exists(self):
        peer_row = "\t".join([
            "cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=",
            "(none)", "(none)", "192.168.50.0/24", "0", "0", "0", "25",
        ])
        dump = "\t".join(["private", "public", "51820", "off"]) + "\n" + peer_row + "\n"
        with patch.object(runtime, "_require_tools"), patch.object(
            runtime, "_interface_exists", return_value=True
        ), patch.object(runtime, "_run", return_value=Mock(returncode=0, stdout=dump, stderr="")):
            status = runtime.tunnel_status("mx123")
        self.assertEqual(status["peer_state"], "waiting_for_handshake")
        self.assertEqual(status["peers"][0]["handshake_age_seconds"], None)

if __name__ == "__main__":
    unittest.main()

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class OpenVPNConfigSmokeTests(unittest.TestCase):
    def setUp(self):
        if not shutil.which("openvpn"):
            self.skipTest("OpenVPN binary is not installed")
        if not shutil.which("openssl"):
            self.skipTest("OpenSSL binary is not installed")
        self.tmp = tempfile.TemporaryDirectory()
        self.work = Path(self.tmp.name)
        self.config_dir = self.work / "openvpn"
        self.config_dir.mkdir()
        self.scripts_dir = self.work / "scripts"
        self.scripts_dir.mkdir()
        for name in ("multix-openvpn-auth", "multix-openvpn-connect", "multix-openvpn-disconnect"):
            shutil.copy2(ROOT / "scripts" / name, self.scripts_dir / name)
            (self.scripts_dir / name).chmod(0o755)
        self.make_certificates()

    def tearDown(self):
        self.tmp.cleanup()

    def run_command(self, *args):
        return subprocess.run(args, check=True, capture_output=True, text=True)

    def make_certificates(self):
        ca_key = self.config_dir / "ca.key"
        ca_crt = self.config_dir / "ca.crt"
        server_key = self.config_dir / "server.key"
        server_crt = self.config_dir / "server.crt"
        csr = self.config_dir / "server.csr"
        ext = self.config_dir / "server.ext"
        ta_key = self.config_dir / "ta.key"
        self.run_command("openssl", "genpkey", "-algorithm", "EC",
                         "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", str(ca_key))
        self.run_command("openssl", "req", "-x509", "-new", "-key", str(ca_key),
                         "-sha256", "-days", "3650", "-subj", "/CN=MULTI-X test CA",
                         "-addext", "basicConstraints=critical,CA:TRUE",
                         "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", str(ca_crt))
        self.run_command("openssl", "genpkey", "-algorithm", "EC",
                         "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", str(server_key))
        self.run_command("openssl", "req", "-new", "-key", str(server_key),
                         "-subj", "/CN=vpn.example.test", "-out", str(csr))
        ext.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:vpn.example.test,IP:192.0.2.10\n",
            encoding="utf-8",
        )
        self.run_command("openssl", "x509", "-req", "-in", str(csr),
                         "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
                         "-out", str(server_crt), "-days", "3650", "-sha256",
                         "-extfile", str(ext))
        self.run_command("openvpn", "--genkey", "secret", str(ta_key))

    def test_installer_client_profile_is_accepted_by_openvpn(self):
        installer = (ROOT / "install.sh").read_text(encoding="utf-8")
        match = re.search(
            r'cat <<EOF\n(client\n.*?)\nEOF\n\s+cat "\$OPENVPN_DIR/ca\.crt"',
            installer, re.DOTALL,
        )
        self.assertIsNotNone(match, "client profile heredoc not found in installer")
        self.assertRegex(match.group(1), r"(?m)^proto tcp-client$")
        self.assertNotRegex(match.group(1), r"(?m)^proto udp4$")
        profile = match.group(1).replace("$DOMAIN", "vpn.example.test")
        profile += "\n" + (self.config_dir / "ca.crt").read_text(encoding="utf-8")
        profile += "</ca>\n<tls-crypt>\n"
        profile += (self.config_dir / "ta.key").read_text(encoding="utf-8")
        profile += "</tls-crypt>\n"
        profile_path = self.config_dir / "client.ovpn"
        profile_path.write_text(profile, encoding="utf-8")
        checked = subprocess.run(
            ["openvpn", "--config", str(profile_path), "--show-ciphers"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertIn("AES-256-GCM", checked.stdout + checked.stderr)

    def test_installer_server_configuration_is_accepted_by_openvpn(self):
        installer = (ROOT / "install.sh").read_text(encoding="utf-8")
        match = re.search(
            r'cat > "\$OPENVPN_DIR/server\.conf" <<EOF\n(.*?)\nEOF',
            installer, re.DOTALL,
        )
        self.assertIsNotNone(match, "server.conf heredoc not found in installer")
        self.assertNotRegex(match.group(1), r"(?m)^\s*username-as-common-name\s*$")
        self.assertRegex(match.group(1), r"(?m)^proto tcp-server$")
        self.assertNotRegex(match.group(1), r"(?m)^proto udp4$")
        self.assertNotRegex(match.group(1), r"(?m)^explicit-exit-notify\\s")
        config = match.group(1).replace("$OPENVPN_DIR", str(self.config_dir))
        config = config.replace("/opt/multi-x/scripts", str(self.scripts_dir))
        config = config.replace("/var/lib/multi-x-openvpn", str(self.work))
        config = config.replace("/run/multi-x-openvpn", str(self.work))
        config = config.replace("user multi-x-openvpn\n", "")
        config = config.replace("group multix-openvpn\n", "")
        config_path = self.config_dir / "server.conf"
        config_path.write_text(config + "\n", encoding="utf-8")
        checked = subprocess.run(
            ["openvpn", "--config", str(config_path), "--show-ciphers"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertIn("AES-256-GCM", checked.stdout + checked.stderr)


if __name__ == "__main__":
    unittest.main()

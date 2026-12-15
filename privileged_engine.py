import grp
import json
import os
import socketserver
import stat
from pathlib import Path

import fulfillment
import l2tp_engine
import openvpn_engine
import sales_engine
import wireguard_runtime

DB = os.environ.get("MULTIX_DB", "/var/lib/multi-x/multix.sqlite3")
CHAP = os.environ.get("MULTIX_CHAP_SECRETS", "/etc/ppp/chap-secrets")
ONLINE = os.environ.get("MULTIX_ONLINE_DIR", "/run/l2tp-online")
SECRET = os.environ.get("MULTIX_SESSION_SECRET", "")
SOCKET = os.environ.get("MULTIX_ENGINE_SOCKET", "/run/multi-x/engine.sock")


def dispatch(data):
    action = data.get("action")
    if action == "create":
        return l2tp_engine.create_account(DB, CHAP, SECRET,
            data.get("username"), data.get("expires_at"), data.get("quota_bytes"), data.get("password"))
    if action == "enabled":
        username = data.get("username")
        enabled = data.get("enabled")
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be boolean")
        result = l2tp_engine.set_enabled(DB, CHAP, SECRET, username, enabled)
        disconnected = [] if enabled else l2tp_engine.disconnect_user(ONLINE, username, db_path=DB)
        return {"changed": result["changed"], "password": result["password"],
                "disconnected_interfaces": disconnected}
    if action == "delete":
        username = data.get("username")
        disconnected = l2tp_engine.disconnect_user(ONLINE, username, db_path=DB)
        result = l2tp_engine.delete_account(DB, CHAP, username)
        return {**result, "disconnected_interfaces": disconnected}
    if action == "wireguard_prepare_key":
        return wireguard_runtime.prepare_tunnel_key(data.get("interface"))
    if action == "wireguard_create":
        return wireguard_runtime.create_tunnel(data.get("config", {}))
    if action == "wireguard_status":
        return wireguard_runtime.tunnel_status(data.get("interface"))
    if action == "wireguard_delete":
        return wireguard_runtime.delete_tunnel(data.get("interface"))
    if action == "fulfill":
        order_id = data.get("order_id")
        if not isinstance(order_id, int) or order_id < 1:
            raise ValueError("Invalid order ID")
        return fulfillment.fulfill_paid_order(DB, CHAP, SECRET, order_id, ONLINE)
    raise ValueError("Unsupported privileged action")


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        raw = self.rfile.readline(8193)
        if not raw or len(raw) > 8192:
            return
        try:
            data = json.loads(raw.decode("utf-8"))
            result = dispatch(data)
            response = {"ok": True, "data": result}
        except Exception as exc:
            response = {"ok": False, "error": str(exc)[:300]}
        self.wfile.write(json.dumps(response, separators=(",", ":")).encode() + b"\n")


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    if len(SECRET) < 32:
        raise SystemExit("MULTIX_SESSION_SECRET is missing or too short")
    l2tp_engine.init_schema(DB)
    openvpn_engine.init_schema(DB)
    sales_engine.init_schema(DB)
    path = Path(SOCKET)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        if not stat.S_ISSOCK(path.stat().st_mode):
            raise SystemExit("Refusing to replace a non-socket engine path")
        path.unlink()
    with Server(str(path), Handler) as server:
        gid = grp.getgrnam("multix").gr_gid
        os.chown(path, 0, gid)
        os.chmod(path, 0o660)
        server.serve_forever()


if __name__ == "__main__":
    main()

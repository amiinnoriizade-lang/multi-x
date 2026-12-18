"""OpenVPN account authentication, concurrent-session control and traffic accounting."""
import csv
import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import sqlite3
import time
from pathlib import Path

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,127}$")
PBKDF2_ITERATIONS = 310_000
SESSION_MISSING_GRACE = 15


class OpenVPNError(Exception):
    pass


def connect(db_path):
    conn = sqlite3.connect(db_path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000")
    return conn


def init_schema(db_path):
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        c.execute("""CREATE TABLE IF NOT EXISTS openvpn_accounts(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            expires_at INTEGER,
            quota_bytes INTEGER,
            used_bytes INTEGER NOT NULL DEFAULT 0,
            max_connections INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )""")
        c.execute("""CREATE TABLE IF NOT EXISTS openvpn_sessions(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_key TEXT NOT NULL,
            username TEXT NOT NULL,
            remote_address TEXT NOT NULL,
            connected_at INTEGER NOT NULL,
            ended_at INTEGER,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            tx_bytes INTEGER NOT NULL DEFAULT 0,
            last_rx_bytes INTEGER NOT NULL DEFAULT 0,
            last_tx_bytes INTEGER NOT NULL DEFAULT 0,
            last_seen_at INTEGER NOT NULL
        )""")
        c.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_openvpn_sessions_active_key
                     ON openvpn_sessions(session_key) WHERE ended_at IS NULL""")
        c.execute("""CREATE INDEX IF NOT EXISTS idx_openvpn_sessions_active_user
                     ON openvpn_sessions(username,ended_at)""")


def make_password():
    return secrets.token_urlsafe(24)


def _password_material(password, salt=None):
    if not isinstance(password, str) or not password or any(ch in password for ch in "\x00\r\n"):
        raise OpenVPNError("Password must be a non-empty single-line value")
    if len(password.encode("utf-8")) > 127:
        raise OpenVPNError("OpenVPN credentials must not exceed 127 UTF-8 bytes (OpenVPN credential buffer limit)")
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITERATIONS
    ).hex()
    return salt, digest


def _validate_username(username):
    if not USERNAME_RE.fullmatch(username or ""):
        raise OpenVPNError("Username must be 1-127 ASCII characters: letters, digits, dot, underscore, @ or hyphen")


def _normalize_remote_address(value):
    value = str(value or "").strip()
    value = value.removeprefix("[AF_INET]").removeprefix("[AF_INET6]")
    if not value or value == "UNDEF":
        raise OpenVPNError("OpenVPN did not provide a valid client address")
    return value


def session_key(username, remote_address):
    raw = (username + "\0" + _normalize_remote_address(remote_address)).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def format_remote_address(remote_ip, remote_port):
    try:
        address = ipaddress.ip_address(str(remote_ip))
        port = int(remote_port)
    except (ValueError, TypeError):
        raise OpenVPNError("Invalid OpenVPN client address")
    if not 1 <= port <= 65535:
        raise OpenVPNError("Invalid OpenVPN client port")
    host = f"[{address}]" if address.version == 6 else str(address)
    return f"{host}:{port}"


def create_account(db_path, username, password, expires_at=None,
                   quota_bytes=None, max_connections=1):
    _validate_username(username)
    password = password if password is not None else make_password()
    salt, digest = _password_material(password)
    now = int(time.time())
    if expires_at is not None and int(expires_at) <= now:
        raise OpenVPNError("Expiry must be in the future")
    if quota_bytes is not None and int(quota_bytes) < 0:
        raise OpenVPNError("Quota cannot be negative")
    if quota_bytes == 0:
        quota_bytes = None
    if isinstance(max_connections, bool) or not isinstance(max_connections, int) or not 1 <= max_connections <= 128:
        raise OpenVPNError("Maximum concurrent connections must be between 1 and 128")
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        if c.execute("SELECT 1 FROM openvpn_accounts WHERE username=?", (username,)).fetchone():
            raise OpenVPNError("OpenVPN username already exists")
        if c.execute("""SELECT 1 FROM openvpn_sessions
                        WHERE username=? AND ended_at IS NULL""", (username,)).fetchone():
            raise OpenVPNError("A previous session is still disconnecting; retry shortly")
        c.execute("""INSERT INTO openvpn_accounts(
            username,password_salt,password_hash,expires_at,quota_bytes,max_connections,created_at,updated_at
        ) VALUES(?,?,?,?,?,?,?,?)""",
        (username, salt, digest, expires_at, quota_bytes, max_connections, now, now))
    return {"username": username, "password": password, "expires_at": expires_at,
            "quota_bytes": quota_bytes, "max_connections": max_connections}


def list_accounts(db_path):
    with connect(db_path) as c:
        rows = c.execute("""SELECT id,username,enabled,expires_at,quota_bytes,used_bytes,
            max_connections,created_at,updated_at FROM openvpn_accounts ORDER BY id DESC""").fetchall()
        return [dict(row) for row in rows]


def authenticate(db_path, username, password, now=None):
    now = int(time.time()) if now is None else int(now)
    if not USERNAME_RE.fullmatch(username or ""):
        return False
    try:
        with connect(db_path) as c:
            row = c.execute("SELECT * FROM openvpn_accounts WHERE username=?", (username,)).fetchone()
        if not row or not row["enabled"]:
            return False
        if row["expires_at"] is not None and row["expires_at"] <= now:
            return False
        if row["quota_bytes"] is not None and row["used_bytes"] >= row["quota_bytes"]:
            return False
        _, digest = _password_material(password, row["password_salt"])
        return hmac.compare_digest(digest, row["password_hash"])
    except (OpenVPNError, ValueError, TypeError):
        return False


def set_enabled(db_path, username, enabled):
    if not isinstance(enabled, bool):
        raise OpenVPNError("enabled must be boolean")
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT * FROM openvpn_accounts WHERE username=?", (username,)).fetchone()
        if not row:
            raise OpenVPNError("OpenVPN account not found")
        if enabled:
            if c.execute("SELECT 1 FROM openvpn_sessions WHERE username=? AND ended_at IS NULL",
                         (username,)).fetchone():
                raise OpenVPNError("A previous OpenVPN session is still disconnecting; retry shortly")
            if row["expires_at"] is not None and row["expires_at"] <= int(time.time()):
                raise OpenVPNError("Account has expired; renew it before enabling")
            if row["quota_bytes"] is not None and row["used_bytes"] >= row["quota_bytes"]:
                raise OpenVPNError("Account quota is exhausted; renew its quota before enabling")
        c.execute("UPDATE openvpn_accounts SET enabled=?,updated_at=? WHERE username=?",
                  (1 if enabled else 0, int(time.time()), username))
    return {"username": username, "enabled": enabled}


def renew_account(db_path, username, add_days, quota_bytes=None, reset_usage=False):
    if isinstance(add_days, bool) or not isinstance(add_days, int) or not 1 <= add_days <= 3650:
        raise OpenVPNError("Renewal days must be between 1 and 3650")
    if quota_bytes is not None and int(quota_bytes) < 0:
        raise OpenVPNError("Quota cannot be negative")
    clear_quota = quota_bytes == 0
    if clear_quota:
        quota_bytes = None
    now = int(time.time())
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT expires_at,quota_bytes,used_bytes,enabled FROM openvpn_accounts WHERE username=?",
                        (username,)).fetchone()
        if not row:
            raise OpenVPNError("OpenVPN account not found")
        if not row["enabled"] and c.execute(
            "SELECT 1 FROM openvpn_sessions WHERE username=? AND ended_at IS NULL", (username,)
        ).fetchone():
            raise OpenVPNError("A disabled account still has a session disconnecting; retry after it ends")
        expiry = max(now, row["expires_at"] or now) + add_days * 86400
        next_quota = None if clear_quota else (row["quota_bytes"] if quota_bytes is None else quota_bytes)
        next_used = 0 if reset_usage else row["used_bytes"]
        c.execute("""UPDATE openvpn_accounts SET expires_at=?,quota_bytes=?,used_bytes=?,enabled=1,updated_at=?
                     WHERE username=?""",
                  (expiry, next_quota, next_used, now, username))
        # The last sampled absolute counters remain the baseline. The next
        # poll charges only bytes transferred after this renewal transaction.
    return {"username": username, "expires_at": expiry,
            "quota_bytes": next_quota, "used_bytes": next_used}


def delete_account(db_path, username):
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT username FROM openvpn_accounts WHERE username=?", (username,)).fetchone()
        if not row:
            raise OpenVPNError("OpenVPN account not found")
        c.execute("DELETE FROM openvpn_accounts WHERE username=?", (username,))
    return {"deleted": True, "username": username}


def session_connect(db_path, username, remote_ip, remote_port, now=None):
    _validate_username(username)
    now = int(time.time()) if now is None else int(now)
    remote = format_remote_address(remote_ip, remote_port)
    key = session_key(username, remote)
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        account = c.execute("SELECT * FROM openvpn_accounts WHERE username=?", (username,)).fetchone()
        if not account or not account["enabled"]:
            raise OpenVPNError("OpenVPN account is missing or disabled")
        if account["expires_at"] is not None and account["expires_at"] <= now:
            raise OpenVPNError("OpenVPN account has expired")
        if account["quota_bytes"] is not None and account["used_bytes"] >= account["quota_bytes"]:
            raise OpenVPNError("OpenVPN account quota is exhausted")
        existing = c.execute("SELECT id FROM openvpn_sessions WHERE session_key=? AND ended_at IS NULL",
                             (key,)).fetchone()
        if existing:
            c.execute("UPDATE openvpn_sessions SET last_seen_at=? WHERE id=?", (now, existing["id"]))
            return {"session_key": key, "already_connected": True}
        count = c.execute("""SELECT COUNT(*) FROM openvpn_sessions
                             WHERE username=? AND ended_at IS NULL""", (username,)).fetchone()[0]
        if count >= account["max_connections"]:
            raise OpenVPNError("Maximum concurrent connections reached")
        c.execute("""INSERT INTO openvpn_sessions(
            session_key,username,remote_address,connected_at,last_seen_at
        ) VALUES(?,?,?,?,?)""", (key, username, remote, now, now))
    return {"session_key": key, "already_connected": False}


def _add_counters(c, row, rx_bytes, tx_bytes, now):
    rx = max(0, int(rx_bytes))
    tx = max(0, int(tx_bytes))
    rx_delta = rx - row["last_rx_bytes"] if rx >= row["last_rx_bytes"] else rx
    tx_delta = tx - row["last_tx_bytes"] if tx >= row["last_tx_bytes"] else tx
    c.execute("""UPDATE openvpn_sessions SET rx_bytes=rx_bytes+?,tx_bytes=tx_bytes+?,
                 last_rx_bytes=?,last_tx_bytes=?,last_seen_at=? WHERE id=?""",
              (rx_delta, tx_delta, rx, tx, now, row["id"]))
    c.execute("UPDATE openvpn_accounts SET used_bytes=used_bytes+?,updated_at=? WHERE username=?",
              (rx_delta + tx_delta, now, row["username"]))
    return rx_delta + tx_delta


def session_down(db_path, username, remote_ip, remote_port,
                 rx_bytes=None, tx_bytes=None, now=None):
    now = int(time.time()) if now is None else int(now)
    remote = format_remote_address(remote_ip, remote_port)
    key = session_key(username, remote)
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT * FROM openvpn_sessions WHERE session_key=? AND ended_at IS NULL",
                        (key,)).fetchone()
        if not row:
            return False
        if rx_bytes is not None and tx_bytes is not None:
            _add_counters(c, row, rx_bytes, tx_bytes, now)
        c.execute("UPDATE openvpn_sessions SET ended_at=?,last_seen_at=? WHERE id=?",
                  (now, now, row["id"]))
    return True


def parse_status(status_path):
    clients = {}
    try:
        with open(status_path, newline="", encoding="utf-8", errors="replace") as stream:
            for row in csv.reader(stream):
                if not row or row[0] != "CLIENT_LIST" or len(row) < 8:
                    continue
                username = row[7] or row[1]
                if not USERNAME_RE.fullmatch(username or ""):
                    continue
                try:
                    remote = _normalize_remote_address(row[2])
                    rx, tx = int(row[3]), int(row[4])
                except (OpenVPNError, ValueError, TypeError):
                    continue
                key = session_key(username, remote)
                clients[key] = {"username": username, "remote_address": remote,
                                "rx_bytes": max(0, rx), "tx_bytes": max(0, tx)}
    except OSError:
        return None
    return clients


def disconnect_user(management_socket, username, db_path):
    """Disconnect active sessions by remote endpoint, not the 64-byte common name."""
    if not USERNAME_RE.fullmatch(username or ""):
        return False
    try:
        with connect(db_path) as c:
            sessions = c.execute(
                "SELECT remote_address FROM openvpn_sessions WHERE username=? AND ended_at IS NULL",
                (username,),
            ).fetchall()
    except (OSError, sqlite3.Error):
        return False

    disconnected = False
    for session in sessions:
        remote = str(session["remote_address"] or "")
        try:
            if remote.startswith("["):
                host, separator, port_text = remote[1:].partition("]:")
                if not separator:
                    continue
            else:
                host, separator, port_text = remote.rpartition(":")
                if not separator:
                    continue
            address = ipaddress.ip_address(host)
            port = int(port_text)
            if address.version != 4 or not 1 <= port <= 65535:
                continue
        except (ValueError, TypeError):
            continue
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(3)
                sock.connect(management_socket)
                if not sock.recv(4096):
                    continue
                sock.sendall(f"kill {address}:{port}\n".encode("ascii"))
                response = ""
                while len(response) < 16384:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    response += chunk.decode("utf-8", "replace")
                    if "SUCCESS" in response:
                        disconnected = True
                        break
                    if "ERROR" in response:
                        break
        except OSError:
            continue
    return disconnected


def poll_accounting(db_path, status_path, management_socket, now=None):
    now = int(time.time()) if now is None else int(now)
    clients = parse_status(status_path)
    status_available = clients is not None
    clients = clients or {}
    updates = 0
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        if status_available:
            for key, client in clients.items():
                row = c.execute("SELECT * FROM openvpn_sessions WHERE session_key=? AND ended_at IS NULL",
                                (key,)).fetchone()
                if row:
                    rx_delta = (client["rx_bytes"] - row["last_rx_bytes"]
                                if client["rx_bytes"] >= row["last_rx_bytes"] else client["rx_bytes"])
                    tx_delta = (client["tx_bytes"] - row["last_tx_bytes"]
                                if client["tx_bytes"] >= row["last_tx_bytes"] else client["tx_bytes"])
                    c.execute("""UPDATE openvpn_sessions SET rx_bytes=rx_bytes+?,tx_bytes=tx_bytes+?,
                                 last_rx_bytes=?,last_tx_bytes=?,last_seen_at=? WHERE id=?""",
                              (rx_delta, tx_delta, client["rx_bytes"], client["tx_bytes"], now, row["id"]))
                    if rx_delta or tx_delta:
                        c.execute("UPDATE openvpn_accounts SET used_bytes=used_bytes+?,updated_at=? WHERE username=?",
                                  (rx_delta + tx_delta, now, client["username"]))
                        updates += 1
                else:
                    c.execute("""INSERT INTO openvpn_sessions(
                        session_key,username,remote_address,connected_at,last_seen_at
                    ) VALUES(?,?,?,?,?)""",
                    (key, client["username"], client["remote_address"], now, now))
                    if client["rx_bytes"] or client["tx_bytes"]:
                        c.execute("""UPDATE openvpn_sessions SET rx_bytes=?,tx_bytes=?,
                                     last_rx_bytes=?,last_tx_bytes=?
                                     WHERE session_key=? AND ended_at IS NULL""",
                                  (client["rx_bytes"], client["tx_bytes"], client["rx_bytes"],
                                   client["tx_bytes"], key))
                        c.execute("UPDATE openvpn_accounts SET used_bytes=used_bytes+?,updated_at=? WHERE username=?",
                                  (client["rx_bytes"] + client["tx_bytes"], now, client["username"]))
                        updates += 1

            # Do not infer disconnects from an unavailable status file. When
            # status is readable, retain newly-created rows for a short grace.
            active = c.execute("SELECT * FROM openvpn_sessions WHERE ended_at IS NULL").fetchall()
            for row in active:
                if row["session_key"] not in clients and now - row["last_seen_at"] > SESSION_MISSING_GRACE:
                    c.execute("UPDATE openvpn_sessions SET ended_at=? WHERE id=? AND ended_at IS NULL",
                              (now, row["id"]))

        accounts = c.execute("""SELECT username,expires_at,quota_bytes,used_bytes
            FROM openvpn_accounts WHERE enabled=1""").fetchall()
        disabled = []
        for account in accounts:
            expired = account["expires_at"] is not None and account["expires_at"] <= now
            exhausted = account["quota_bytes"] is not None and account["used_bytes"] >= account["quota_bytes"]
            if expired or exhausted:
                c.execute("UPDATE openvpn_accounts SET enabled=0,updated_at=? WHERE username=? AND enabled=1",
                          (now, account["username"]))
                disabled.append(account["username"])
        blocked = c.execute("""SELECT DISTINCT s.username FROM openvpn_sessions s
            LEFT JOIN openvpn_accounts a ON a.username=s.username
            WHERE s.ended_at IS NULL AND (a.username IS NULL OR a.enabled=0)""").fetchall()

    # Retry management disconnects even when the status file is unreadable.
    disconnect = sorted(set(disabled + [row["username"] for row in blocked]))
    disconnected = []
    for username in disconnect:
        if disconnect_user(management_socket, username, db_path):
            disconnected.append(username)
    return {"status_available": status_available, "counter_updates": updates,
            "disabled_accounts": disabled, "disconnected_accounts": disconnected}

def recover_sessions(db_path, status_path, management_socket=None, now=None):
    """Finalize DB sessions left by a previous OpenVPN daemon instance."""
    now = int(time.time()) if now is None else int(now)
    clients = parse_status(status_path)
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        if clients is not None:
            # Only update sessions already recorded by client-connect. Do not
            # recreate rows from a possibly stale status snapshot.
            for key, client in clients.items():
                row = c.execute(
                    "SELECT * FROM openvpn_sessions WHERE session_key=? AND ended_at IS NULL",
                    (key,),
                ).fetchone()
                if not row:
                    continue
                rx_delta = max(0, client["rx_bytes"] - row["last_rx_bytes"])
                tx_delta = max(0, client["tx_bytes"] - row["last_tx_bytes"])
                c.execute("""UPDATE openvpn_sessions SET rx_bytes=rx_bytes+?,tx_bytes=tx_bytes+?,
                             last_rx_bytes=MAX(last_rx_bytes,?),last_tx_bytes=MAX(last_tx_bytes,?),
                             last_seen_at=? WHERE id=?""",
                          (rx_delta, tx_delta, client["rx_bytes"], client["tx_bytes"], now, row["id"]))
                if rx_delta or tx_delta:
                    c.execute("UPDATE openvpn_accounts SET used_bytes=used_bytes+?,updated_at=? WHERE username=?",
                              (rx_delta + tx_delta, now, row["username"]))
        accounts = c.execute("""SELECT username,expires_at,quota_bytes,used_bytes
            FROM openvpn_accounts WHERE enabled=1""").fetchall()
        for account in accounts:
            expired = account["expires_at"] is not None and account["expires_at"] <= now
            exhausted = account["quota_bytes"] is not None and account["used_bytes"] >= account["quota_bytes"]
            if expired or exhausted:
                c.execute("UPDATE openvpn_accounts SET enabled=0,updated_at=? WHERE username=?",
                          (now, account["username"]))
        c.execute("""UPDATE openvpn_sessions SET ended_at=?,last_seen_at=?
                     WHERE ended_at IS NULL""", (now, now))

def main():
    import os
    import sys
    if len(sys.argv) != 2 or sys.argv[1] not in {"poll", "recover"}:
        raise SystemExit("usage: openvpn_engine.py poll|recover")
    db = os.environ.get("MULTIX_OPENVPN_DB", "/var/lib/multi-x-openvpn/openvpn.sqlite3")
    status = os.environ.get("MULTIX_OPENVPN_STATUS", "/run/multi-x-openvpn/status.log")
    management = os.environ.get("MULTIX_OPENVPN_MANAGEMENT", "/run/multi-x-openvpn/mgmt.sock")
    init_schema(db)
    if sys.argv[1] == "recover":
        recover_sessions(db, status, management)
        return
    last_warning = 0.0
    while True:
        result = poll_accounting(db, status, management)
        if not result["status_available"] and time.monotonic() - last_warning >= 30:
            print("OpenVPN status file is unavailable; traffic quota sampling is paused", file=sys.stderr)
            last_warning = time.monotonic()
        time.sleep(max(1, int(os.environ.get("MULTIX_OPENVPN_ACCOUNTING_INTERVAL", "2"))))


if __name__ == "__main__":
    main()

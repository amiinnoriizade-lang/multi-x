"""Safe L2TP account-file adapter.

This module manages only MULTI-X-owned CHAP entries. It never rewrites IPsec,
xl2tpd, firewall, routing, or unrelated PPP configuration.
"""
import fcntl
import os
import re
import secrets
import sqlite3
import tempfile
import time
from pathlib import Path

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{2,48}$")
PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%_-"


class L2TPError(Exception):
    pass


def connect(db_path):
    conn = sqlite3.connect(db_path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000")
    return conn


def init_schema(db_path):
    with connect(db_path) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS vpn_accounts(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            expires_at INTEGER,
            quota_bytes INTEGER,
            used_bytes INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )""")
        c.execute("""CREATE TABLE IF NOT EXISTS vpn_sessions(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            iface TEXT NOT NULL UNIQUE,
            remote_ip TEXT,
            started_at INTEGER NOT NULL,
            ended_at INTEGER,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            tx_bytes INTEGER NOT NULL DEFAULT 0
        )""")


def make_password(length=20):
    return "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(length))


def password_digest(password, secret):
    import hashlib, hmac
    return hmac.new(secret.encode(), password.encode(), hashlib.sha256).hexdigest()


def _read_lines(path):
    p = Path(path)
    if not p.exists():
        return []
    return p.read_text(encoding="utf-8").splitlines()


def _write_lines_atomic(path, lines):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".multix-chap-", dir=str(p.parent), text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines).rstrip() + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, p)
        os.chmod(p, 0o600)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def _replace_managed_entry(path, username, line_or_none):
    lock_path = str(path) + ".multix.lock"
    Path(lock_path).parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        lines = _read_lines(path)
        matches = [i for i, line in enumerate(lines)
                   if line.strip() and not line.lstrip().startswith("#")
                   and line.split()[0] == username]
        if len(matches) > 1:
            raise L2TPError("Duplicate username entries exist in CHAP secrets; manual review required")
        if line_or_none is None:
            lines = [line for line in lines if not (
                line.strip() and not line.lstrip().startswith("#")
                and line.split()[0] == username)]
        elif matches:
            lines[matches[0]] = line_or_none
        else:
            lines.append(line_or_none)
        _write_lines_atomic(path, lines)


def list_accounts(db_path):
    with connect(db_path) as c:
        rows = c.execute("""SELECT id,username,enabled,expires_at,quota_bytes,
            used_bytes,created_at,updated_at FROM vpn_accounts ORDER BY id DESC""").fetchall()
        return [dict(r) for r in rows]


def create_account(db_path, chap_path, secret, username, expires_at=None, quota_bytes=None):
    if not USERNAME_RE.fullmatch(username or ""):
        raise L2TPError("Username must be 2-48 characters: letters, digits, dot, underscore or hyphen")
    now = int(time.time())
    if expires_at is not None and expires_at <= now:
        raise L2TPError("Expiry must be in the future")
    if quota_bytes is not None and quota_bytes <= 0:
        raise L2TPError("Quota must be positive")
    password = make_password()
    with connect(db_path) as c:
        if c.execute("SELECT 1 FROM vpn_accounts WHERE username=?", (username,)).fetchone():
            raise L2TPError("Username already exists")
        existing = [x for x in _read_lines(chap_path)
                    if x.strip() and not x.lstrip().startswith("#") and x.split()[0] == username]
        if existing:
            raise L2TPError("Username already exists in CHAP secrets and is not owned by MULTI-X")
        _replace_managed_entry(chap_path, username, f'{username} l2tp-server "{password}" *')
        try:
            c.execute("""INSERT INTO vpn_accounts(username,password_hash,expires_at,quota_bytes,
                created_at,updated_at) VALUES(?,?,?,?,?,?)""",
                (username, password_digest(password, secret), expires_at, quota_bytes, now, now))
        except Exception:
            _replace_managed_entry(chap_path, username, None)
            raise
    return {"username": username, "password": password, "expires_at": expires_at,
            "quota_bytes": quota_bytes}


def set_enabled(db_path, chap_path, secret, username, enabled):
    now = int(time.time())
    with connect(db_path) as c:
        row = c.execute("SELECT * FROM vpn_accounts WHERE username=?", (username,)).fetchone()
        if not row:
            raise L2TPError("Account not found")
        if bool(row["enabled"]) == bool(enabled):
            return {"changed": False, "password": None}
        password = None
        if enabled:
            password = make_password()
            _replace_managed_entry(chap_path, username, f'{username} l2tp-server "{password}" *')
            digest = password_digest(password, secret)
        else:
            _replace_managed_entry(chap_path, username, None)
            digest = row["password_hash"]
        c.execute("UPDATE vpn_accounts SET enabled=?,password_hash=?,updated_at=? WHERE username=?",
                  (1 if enabled else 0, digest, now, username))
    return {"changed": True, "password": password}


def renew_account(db_path, username, expires_at=None, add_days=None):
    if (expires_at is None) == (add_days is None):
        raise L2TPError("Provide either expires_at or add_days")
    if add_days is not None and (add_days < 1 or add_days > 3650):
        raise L2TPError("add_days must be between 1 and 3650")
    with connect(db_path) as c:
        row = c.execute("SELECT expires_at FROM vpn_accounts WHERE username=?", (username,)).fetchone()
        if not row:
            raise L2TPError("Account not found")
        if add_days is not None:
            base = max(int(time.time()), row["expires_at"] or int(time.time()))
            expires_at = base + add_days * 86400
        if expires_at <= int(time.time()):
            raise L2TPError("Expiry must be in the future")
        c.execute("UPDATE vpn_accounts SET expires_at=?,updated_at=? WHERE username=?",
                  (expires_at, int(time.time()), username))
    return {"username": username, "expires_at": expires_at}


def delete_account(db_path, chap_path, username):
    with connect(db_path) as c:
        row = c.execute("SELECT id FROM vpn_accounts WHERE username=?", (username,)).fetchone()
        if not row:
            raise L2TPError("Account not found")
        _replace_managed_entry(chap_path, username, None)
        c.execute("DELETE FROM vpn_sessions WHERE username=?", (username,))
        c.execute("DELETE FROM vpn_accounts WHERE username=?", (username,))
    return {"deleted": True, "username": username}


def online_accounts(online_dir):
    result = []
    p = Path(online_dir)
    if not p.exists():
        return result
    for f in p.iterdir():
        if not f.is_file() or not f.name.startswith("ppp"):
            continue
        try:
            parts = f.read_text(encoding="utf-8").strip().split()
            if len(parts) >= 3:
                result.append({"username": parts[0], "remote_ip": parts[1],
                               "iface": parts[2], "connected_at": parts[3] if len(parts) > 3 else None})
        except OSError:
            continue
    return result

def disconnect_user(online_dir, username, pid_dir="/run"):
    """Terminate only PPPD processes mapped to this username by MULTI-X online hook data."""
    import signal
    stopped = []
    for item in online_accounts(online_dir):
        if item["username"] != username:
            continue
        pid_file = Path(pid_dir) / (item["iface"] + ".pid")
        try:
            pid = int(pid_file.read_text().strip())
            cmdline = Path("/proc") .joinpath(str(pid), "cmdline").read_bytes().replace(b"\\x00", b" ").decode(errors="ignore")
            if "pppd" not in cmdline or "options.xl2tpd" not in cmdline:
                continue
            os.kill(pid, signal.SIGTERM)
            stopped.append(item["iface"])
        except (OSError, ValueError, ProcessLookupError):
            continue
    return stopped

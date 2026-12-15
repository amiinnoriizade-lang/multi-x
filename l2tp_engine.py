"""Safe L2TP account-file adapter.

This module manages only MULTI-X-owned CHAP entries. It never rewrites IPsec,
xl2tpd, firewall, routing, or unrelated PPP configuration.
"""
import fcntl
import json
import os
import re
import secrets
import shlex
import sqlite3
import tempfile
import time
from pathlib import Path

USERNAME_RE = re.compile(r"^[^\x00-\x1f\x7f]+$")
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
        c.execute("BEGIN IMMEDIATE")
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
        # In MULTI-X, a zero traffic quota means unlimited. Normalize legacy
        # zero values so every enforcement path sees the same representation.
        c.execute("UPDATE vpn_accounts SET quota_bytes=NULL WHERE quota_bytes=0")
        c.execute("""CREATE TABLE IF NOT EXISTS vpn_sessions(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            iface TEXT NOT NULL,
            remote_ip TEXT,
            started_at INTEGER NOT NULL,
            ended_at INTEGER,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            tx_bytes INTEGER NOT NULL DEFAULT 0,
            last_rx_bytes INTEGER NOT NULL DEFAULT 0,
            last_tx_bytes INTEGER NOT NULL DEFAULT 0,
            ppp_pid INTEGER
        )""")
        cols = {r["name"] for r in c.execute("PRAGMA table_info(vpn_sessions)")}
        if "last_rx_bytes" not in cols:
            c.execute("ALTER TABLE vpn_sessions ADD COLUMN last_rx_bytes INTEGER NOT NULL DEFAULT 0")
        if "last_tx_bytes" not in cols:
            c.execute("ALTER TABLE vpn_sessions ADD COLUMN last_tx_bytes INTEGER NOT NULL DEFAULT 0")
        if "ppp_pid" not in cols:
            c.execute("ALTER TABLE vpn_sessions ADD COLUMN ppp_pid INTEGER")

        # Older MULTI-X builds enforced one lifetime row per PPP interface.
        # Rebuild that table so a reused pppN interface can retain session history.
        unique_iface = False
        for index in c.execute("PRAGMA index_list(vpn_sessions)").fetchall():
            if index["unique"]:
                names = [r["name"] for r in c.execute(
                    "PRAGMA index_info(" + '"' + index["name"].replace('"', '""') + '"' + ")"
                ).fetchall()]
                if names == ["iface"]:
                    unique_iface = True
                    break
        if unique_iface:
            c.execute("""CREATE TABLE vpn_sessions_new(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                iface TEXT NOT NULL,
                remote_ip TEXT,
                started_at INTEGER NOT NULL,
                ended_at INTEGER,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                tx_bytes INTEGER NOT NULL DEFAULT 0,
                last_rx_bytes INTEGER NOT NULL DEFAULT 0,
                last_tx_bytes INTEGER NOT NULL DEFAULT 0,
                ppp_pid INTEGER
            )""")
            c.execute("""INSERT INTO vpn_sessions_new(
                id,username,iface,remote_ip,started_at,ended_at,rx_bytes,tx_bytes,last_rx_bytes,last_tx_bytes,ppp_pid
            ) SELECT id,username,iface,remote_ip,started_at,ended_at,rx_bytes,tx_bytes,last_rx_bytes,last_tx_bytes,NULL
              FROM vpn_sessions""")
            c.execute("DROP TABLE vpn_sessions")
            c.execute("ALTER TABLE vpn_sessions_new RENAME TO vpn_sessions")
        c.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_vpn_sessions_active_iface
                     ON vpn_sessions(iface) WHERE ended_at IS NULL""")
        c.execute("""CREATE INDEX IF NOT EXISTS idx_vpn_sessions_username_active
                     ON vpn_sessions(username,ended_at)""")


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
        # The temporary file already has the final restrictive mode;
        # rename preserves it and avoids a fallible operation after replacement.
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, p)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def _secrets_field(value):
    if not isinstance(value, str) or not value or any(ch in value for ch in "\x00\r\n"):
        raise L2TPError("Username and password must be non-empty single-line values")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _validate_l2tp_credentials(username, password):
    # Ubuntu's stock pppd uses MAXNAMELEN=256 (including NUL) and
    # MAXSECRETLEN=256 for CHAP secrets. MS-CHAPv2 cannot authenticate
    # longer secrets reliably; reject instead of silently accepting truncation.
    try:
        username_bytes = username.encode("utf-8")
        password_bytes = password.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise L2TPError("Credentials must be valid UTF-8 text") from exc
    if len(username_bytes) > 255:
        raise L2TPError("L2TP username exceeds the pppd limit of 255 UTF-8 bytes")
    if len(password_bytes) > 256:
        raise L2TPError("L2TP password exceeds the pppd MS-CHAPv2 limit of 256 UTF-8 bytes")


def _entry_username(line):
    try:
        fields = shlex.split(line, comments=True, posix=True)
        return fields[0] if fields else None
    except ValueError:
        return None


def _replace_managed_entry(path, username, line_or_none):
    lock_path = str(path) + ".multix.lock"
    Path(lock_path).parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        lines = _read_lines(path)
        matches = [i for i, line in enumerate(lines)
                   if line.strip() and not line.lstrip().startswith("#")
                   and _entry_username(line) == username]
        if len(matches) > 1:
            raise L2TPError("Duplicate username entries exist in CHAP secrets; manual review required")
        if line_or_none is None:
            lines = [line for line in lines if not (
                line.strip() and not line.lstrip().startswith("#")
                and _entry_username(line) == username)]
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


def create_account(db_path, chap_path, secret, username, expires_at=None, quota_bytes=None, password=None):
    if not USERNAME_RE.fullmatch(username or ""):
        raise L2TPError("Username cannot contain control characters or line breaks")
    _secrets_field(username)
    if password is not None:
        _secrets_field(password)
        _validate_l2tp_credentials(username, password)
    now = int(time.time())
    if expires_at is not None and expires_at <= now:
        raise L2TPError("Expiry must be in the future")
    if quota_bytes is not None and quota_bytes < 0:
        raise L2TPError("Quota cannot be negative")
    if quota_bytes == 0:
        quota_bytes = None
    password = password if password is not None else make_password()
    _validate_l2tp_credentials(username, password)
    chap_changed = False
    try:
        with connect(db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            if c.execute("SELECT 1 FROM vpn_accounts WHERE username=?", (username,)).fetchone():
                raise L2TPError("Username already exists")
            if c.execute("SELECT 1 FROM vpn_sessions WHERE username=? AND ended_at IS NULL",
                         (username,)).fetchone():
                raise L2TPError("A previous session for this username is still disconnecting; retry after it ends")
            existing = [x for x in _read_lines(chap_path)
                        if x.strip() and not x.lstrip().startswith("#") and _entry_username(x) == username]
            if existing:
                raise L2TPError("Username already exists in CHAP secrets and is not owned by MULTI-X")
            _replace_managed_entry(chap_path, username, f'{_secrets_field(username)} l2tp-server {_secrets_field(password)} *')
            chap_changed = True
            c.execute("""INSERT INTO vpn_accounts(username,password_hash,expires_at,quota_bytes,
                created_at,updated_at) VALUES(?,?,?,?,?,?)""",
                (username, password_digest(password, secret), expires_at, quota_bytes, now, now))
    except Exception:
        if chap_changed:
            _replace_managed_entry(chap_path, username, None)
        raise
    return {"username": username, "password": password, "expires_at": expires_at,
            "quota_bytes": quota_bytes}


def set_enabled(db_path, chap_path, secret, username, enabled,
                only_if_blocked=False, now=None):
    now = int(time.time()) if now is None else int(now)
    previous_entry = None
    chap_changed = False
    try:
        with connect(db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM vpn_accounts WHERE username=?", (username,)).fetchone()
            if not row:
                raise L2TPError("Account not found")
            if bool(row["enabled"]) == bool(enabled):
                return {"changed": False, "password": None}
            if not enabled and only_if_blocked:
                expired = row["expires_at"] is not None and row["expires_at"] <= now
                exhausted = row["quota_bytes"] is not None and row["used_bytes"] >= row["quota_bytes"]
                if not expired and not exhausted:
                    return {"changed": False, "password": None}
            if enabled:
                if c.execute("SELECT 1 FROM vpn_sessions WHERE username=? AND ended_at IS NULL",
                             (username,)).fetchone():
                    raise L2TPError("A previous PPP session is still disconnecting; retry after it ends")
                if row["expires_at"] is not None and row["expires_at"] <= now:
                    raise L2TPError("Account has expired; renew it before enabling")
                if row["quota_bytes"] is not None and row["used_bytes"] >= row["quota_bytes"]:
                    raise L2TPError("Account quota is exhausted; renew its quota before enabling")
            previous_entries = [line for line in _read_lines(chap_path)
                                if line.strip() and not line.lstrip().startswith("#")
                                and _entry_username(line) == username]
            if len(previous_entries) > 1:
                raise L2TPError("Duplicate username entries exist in CHAP secrets; manual review required")
            previous_entry = previous_entries[0] if previous_entries else None
            password = None
            if enabled:
                password = make_password()
                _validate_l2tp_credentials(username, password)
                _replace_managed_entry(chap_path, username, f'{_secrets_field(username)} l2tp-server {_secrets_field(password)} *')
                digest = password_digest(password, secret)
            else:
                _replace_managed_entry(chap_path, username, None)
                digest = row["password_hash"]
            chap_changed = True
            c.execute("UPDATE vpn_accounts SET enabled=?,password_hash=?,updated_at=? WHERE username=?",
                      (1 if enabled else 0, digest, now, username))
    except Exception:
        if chap_changed:
            _replace_managed_entry(chap_path, username, previous_entry)
        raise
    return {"changed": True, "password": password}

def renew_account(db_path, username, expires_at=None, add_days=None,
                  quota_bytes=None, reset_usage=False, sysfs_dir="/sys/class/net"):
    if (expires_at is None) == (add_days is None):
        raise L2TPError("Provide either expires_at or add_days")
    if add_days is not None and (add_days < 1 or add_days > 3650):
        raise L2TPError("add_days must be between 1 and 3650")
    if quota_bytes is not None and quota_bytes < 0:
        raise L2TPError("Quota cannot be negative")
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT expires_at,quota_bytes,used_bytes FROM vpn_accounts WHERE username=?",
                        (username,)).fetchone()
        if not row:
            raise L2TPError("Account not found")
        if add_days is not None:
            base = max(int(time.time()), row["expires_at"] or int(time.time()))
            expires_at = base + add_days * 86400
        if expires_at <= int(time.time()):
            raise L2TPError("Expiry must be in the future")
        next_quota = row["quota_bytes"] if quota_bytes is None else (None if quota_bytes == 0 else quota_bytes)
        next_used = 0 if reset_usage else row["used_bytes"]
        c.execute("""UPDATE vpn_accounts SET expires_at=?,quota_bytes=?,used_bytes=?,updated_at=?
                     WHERE username=?""",
                  (expires_at, next_quota, next_used, int(time.time()), username))
        if reset_usage:
            # Start the renewed quota window at the current live counters so
            # bytes sent before renewal but not yet sampled are not charged to it.
            sessions = c.execute(
                "SELECT id,iface FROM vpn_sessions WHERE username=? AND ended_at IS NULL",
                (username,)
            ).fetchall()
            for session in sessions:
                counters = _iface_counters(session["iface"], sysfs_dir)
                if counters is not None:
                    c.execute("UPDATE vpn_sessions SET last_rx_bytes=?,last_tx_bytes=? WHERE id=?",
                              (counters[0], counters[1], session["id"]))
    return {"username": username, "expires_at": expires_at,
            "quota_bytes": next_quota, "used_bytes": next_used}


def delete_account(db_path, chap_path, username):
    previous_entry = None
    chap_changed = False
    try:
        with connect(db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT id FROM vpn_accounts WHERE username=?", (username,)).fetchone()
            if not row:
                raise L2TPError("Account not found")
            previous_entries = [line for line in _read_lines(chap_path)
                                if line.strip() and not line.lstrip().startswith("#")
                                and _entry_username(line) == username]
            if len(previous_entries) > 1:
                raise L2TPError("Duplicate username entries exist in CHAP secrets; manual review required")
            previous_entry = previous_entries[0] if previous_entries else None
            _replace_managed_entry(chap_path, username, None)
            chap_changed = True
            # Keep session history while the PPP down-hook finalizes traffic counters.
            c.execute("DELETE FROM vpn_accounts WHERE username=?", (username,))
    except Exception:
        if chap_changed:
            _replace_managed_entry(chap_path, username, previous_entry)
        raise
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
            raw = f.read_text(encoding="utf-8").strip()
            if raw.startswith("{"):
                item = json.loads(raw)
                if isinstance(item, dict) and item.get("iface") == f.name:
                    result.append(item)
            else:
                parts = raw.split()
                if len(parts) >= 3:
                    result.append({"username": parts[0], "remote_ip": parts[1],
                                   "iface": parts[2], "connected_at": parts[3] if len(parts) > 3 else None})
        except (OSError, ValueError):
            continue
    return result

def _pppd_pid_for_iface(iface, pid_dir="/run", proc_dir="/proc", candidate_pid=None):
    """Return only the PID belonging to this hook's xl2tpd pppd process."""
    if not re.fullmatch(r"ppp[0-9]+", iface or ""):
        return None

    def verified(pid):
        try:
            pid = int(pid)
            if pid <= 1:
                return None
            raw = (Path(proc_dir) / str(pid) / "cmdline").read_bytes()
            argv = [part.decode(errors="ignore") for part in raw.split(b"\x00") if part]
            if (not argv or Path(argv[0]).name != "pppd"
                    or not any(Path(arg).name == "options.xl2tpd" for arg in argv)):
                return None
            return pid
        except (OSError, TypeError, ValueError, ProcessLookupError):
            return None

    # A hook-provided PID identifies the exact pppd instance that invoked it.
    # Never substitute a newer pppN.pid value for a stale hook: Linux may have
    # already reused the interface, and that could terminate a different user.
    if candidate_pid is not None:
        return verified(candidate_pid)

    # Compatibility fallback for environments where pppd does not export PID.
    try:
        file_pid = (Path(pid_dir) / (iface + ".pid")).read_text().strip()
    except OSError:
        return None
    return verified(file_pid)


def active_sessions(db_path, sysfs_dir="/sys/class/net"):
    """Return sessions backed by a currently existing PPP network interface."""
    with connect(db_path) as c:
        rows = c.execute(
            "SELECT username,iface,remote_ip,started_at FROM vpn_sessions WHERE ended_at IS NULL ORDER BY started_at"
        ).fetchall()
    result = []
    for row in rows:
        iface = row["iface"]
        if not re.fullmatch(r"ppp[0-9]+", iface or ""):
            continue
        if not (Path(sysfs_dir) / iface).exists():
            continue
        result.append({
            "username": row["username"],
            "iface": iface,
            "remote_ip": row["remote_ip"],
            "connected_at": row["started_at"],
        })
    return result


def disconnect_user(online_dir, username, pid_dir="/run", proc_dir="/proc", db_path=None):
    """Terminate matching MULTI-X PPP sessions, using DB sessions if marker is missing."""
    import signal
    interfaces = {
        item["iface"] for item in online_accounts(online_dir)
        if item.get("username") == username and re.fullmatch(r"ppp[0-9]+", item.get("iface", ""))
    }
    if db_path:
        with connect(db_path) as c:
            rows = c.execute(
                "SELECT iface FROM vpn_sessions WHERE username=? AND ended_at IS NULL",
                (username,)
            ).fetchall()
        interfaces.update(row["iface"] for row in rows
                          if re.fullmatch(r"ppp[0-9]+", row["iface"] or ""))
    stopped = []
    for iface in sorted(interfaces):
        pid = _pppd_pid_for_iface(iface, pid_dir, proc_dir)
        if pid is None:
            continue
        try:
            os.kill(pid, signal.SIGTERM)
            stopped.append(iface)
        except (OSError, ProcessLookupError):
            continue
    return stopped


def _iface_counters(iface, sysfs_dir="/sys/class/net"):
    if not re.fullmatch(r"ppp[0-9]+", iface or ""):
        raise L2TPError("Invalid PPP interface")
    base = Path(sysfs_dir) / iface / "statistics"
    try:
        return (int((base / "rx_bytes").read_text().strip()),
                int((base / "tx_bytes").read_text().strip()))
    except (OSError, ValueError):
        return None


def _terminate_pppd_iface(iface, pid_dir="/run", proc_dir="/proc", candidate_pid=None):
    """Terminate only a verified pppd process for a rejected session."""
    import signal
    pid = _pppd_pid_for_iface(iface, pid_dir, proc_dir, candidate_pid)
    if pid is None:
        return False
    try:
        os.kill(pid, signal.SIGTERM)
        return True
    except (OSError, ProcessLookupError):
        return False


def session_up(db_path, online_dir, username, iface, remote_ip="", connected_at=None,
               sysfs_dir="/sys/class/net", pid_dir="/run", proc_dir="/proc", pppd_pid=None):
    if not USERNAME_RE.fullmatch(username or ""):
        _terminate_pppd_iface(iface, pid_dir, proc_dir, pppd_pid)
        raise L2TPError("Invalid PPP peer name")
    counters = _iface_counters(iface, sysfs_dir) or (0, 0)
    now = int(time.time())
    stamp = connected_at or time.strftime("%F %T", time.localtime(now))
    previous = None
    try:
        with connect(db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            # A Linux PPP interface name can be reused immediately. Finalize any
            # stale row for this interface before validating the new peer, even
            # when the new account will be rejected.
            previous = c.execute(
                "SELECT * FROM vpn_sessions WHERE iface=? AND ended_at IS NULL", (iface,)
            ).fetchone()
            if previous:
                # The interface name has been reused by a new PPP process.
                # Its current counters belong to the new peer, so never add
                # them to the previous account. Keep the last safely sampled
                # totals; the normal ip-down hook records final counters first.
                c.execute("UPDATE vpn_sessions SET ended_at=? WHERE id=? AND ended_at IS NULL",
                          (now, previous["id"]))

            account = c.execute("SELECT enabled,expires_at,quota_bytes,used_bytes FROM vpn_accounts WHERE username=?",
                                (username,)).fetchone()
            rejection = None
            if not account or not account["enabled"]:
                rejection = "Account is missing or disabled"
            elif account["expires_at"] is not None and account["expires_at"] <= now:
                rejection = "Account has expired"
            elif account["quota_bytes"] is not None and account["used_bytes"] >= account["quota_bytes"]:
                rejection = "Account quota is exhausted"
            if not rejection:
                try:
                    pppd_pid = int(pppd_pid) if pppd_pid is not None else None
                except (TypeError, ValueError):
                    pppd_pid = None
                if pppd_pid is not None and pppd_pid <= 1:
                    pppd_pid = None
                c.execute("""INSERT INTO vpn_sessions(username,iface,remote_ip,started_at,ended_at,
                    rx_bytes,tx_bytes,last_rx_bytes,last_tx_bytes,ppp_pid)
                    VALUES(?,?,?,?,NULL,0,0,?,?,?)""",
                    (username, iface, remote_ip, now, counters[0], counters[1], pppd_pid))
    except Exception:
        # Never leave an authenticated PPP link online without a durable
        # accounting session if the database is unavailable or corrupt.
        _terminate_pppd_iface(iface, pid_dir, proc_dir)
        raise
    if previous:
        try:
            (Path(online_dir) / iface).unlink()
        except FileNotFoundError:
            pass
    if rejection:
        _terminate_pppd_iface(iface, pid_dir, proc_dir)
        raise L2TPError(rejection)
    import grp
    p = Path(online_dir)
    temp = p / (iface + ".tmp")
    target = p / iface
    try:
        p.mkdir(parents=True, exist_ok=True)
        try:
            gid = grp.getgrnam("multix").gr_gid
            os.chown(p, 0, gid)
            os.chmod(p, 0o750)
        except KeyError:
            os.chmod(p, 0o700)
        temp.write_text(json.dumps({"username": username, "remote_ip": remote_ip or "unknown",
            "iface": iface, "connected_at": stamp, "ppp_pid": pppd_pid}, ensure_ascii=False) + "\n", encoding="utf-8")
        try:
            os.chown(temp, 0, grp.getgrnam("multix").gr_gid)
            os.chmod(temp, 0o640)
        except KeyError:
            os.chmod(temp, 0o600)
        os.replace(temp, target)

        # Close the race where an administrator disables/deletes the account
        # after PPP authentication but before its online marker is visible.
        with connect(db_path) as c:
            current = c.execute(
                "SELECT enabled,expires_at,quota_bytes,used_bytes FROM vpn_accounts WHERE username=?",
                (username,)
            ).fetchone()
        if not current or not current["enabled"]:
            raise L2TPError("Account was disabled during session establishment")
        if current["expires_at"] is not None and current["expires_at"] <= int(time.time()):
            raise L2TPError("Account expired during session establishment")
        if current["quota_bytes"] is not None and current["used_bytes"] >= current["quota_bytes"]:
            raise L2TPError("Account quota was exhausted during session establishment")
    except Exception:
        try:
            temp.unlink()
        except OSError:
            pass
        try:
            target.unlink()
        except OSError:
            pass
        try:
            with connect(db_path) as c:
                c.execute("UPDATE vpn_sessions SET ended_at=? WHERE iface=? AND ended_at IS NULL",
                          (int(time.time()), iface))
        finally:
            _terminate_pppd_iface(iface, pid_dir, proc_dir)
        raise


def poll_accounting(db_path, chap_path, online_dir, secret, sysfs_dir="/sys/class/net", pid_dir="/run", proc_dir="/proc", now=None):
    now = int(time.time()) if now is None else int(now)
    updates = 0
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        sessions = c.execute("SELECT * FROM vpn_sessions WHERE ended_at IS NULL").fetchall()
        for session in sessions:
            counters = _iface_counters(session["iface"], sysfs_dir)
            if counters is None:
                iface_path = Path(sysfs_dir) / session["iface"]
                if iface_path.exists():
                    # The interface still exists; a transient statistics read
                    # failure must not be mistaken for a disconnected session.
                    continue
                # A PPP interface that has disappeared is no longer active.
                # Close its DB row and remove only its MULTI-X marker.
                c.execute("UPDATE vpn_sessions SET ended_at=? WHERE id=? AND ended_at IS NULL",
                          (now, session["id"]))
                try:
                    (Path(online_dir) / session["iface"]).unlink()
                except OSError:
                    pass
                continue
            # PPP interface counters can reset after a driver/session reset. Treat a
            # lower counter as a fresh counter epoch instead of freezing accounting.
            rx_delta = counters[0] - session["last_rx_bytes"] if counters[0] >= session["last_rx_bytes"] else counters[0]
            tx_delta = counters[1] - session["last_tx_bytes"] if counters[1] >= session["last_tx_bytes"] else counters[1]
            c.execute("""UPDATE vpn_sessions SET rx_bytes=rx_bytes+?,tx_bytes=tx_bytes+?,
                last_rx_bytes=?,last_tx_bytes=? WHERE id=?""",
                (rx_delta, tx_delta, counters[0], counters[1], session["id"]))
            if rx_delta or tx_delta:
                c.execute("UPDATE vpn_accounts SET used_bytes=used_bytes+?,updated_at=? WHERE username=?",
                          (rx_delta + tx_delta, now, session["username"]))
                updates += 1
        accounts = c.execute("SELECT username,enabled,expires_at,quota_bytes,used_bytes FROM vpn_accounts WHERE enabled=1").fetchall()
        blocked_rows = c.execute("""SELECT DISTINCT s.username
            FROM vpn_sessions s LEFT JOIN vpn_accounts a ON a.username=s.username
            WHERE s.ended_at IS NULL AND (a.username IS NULL OR a.enabled=0)""").fetchall()
    disabled = []
    for account in accounts:
        expired = account["expires_at"] is not None and account["expires_at"] <= now
        exhausted = bool(account["quota_bytes"] and account["used_bytes"] >= account["quota_bytes"])
        if expired or exhausted:
            result = set_enabled(db_path, chap_path, secret, account["username"], False,
                                 only_if_blocked=True, now=now)
            if result["changed"]:
                disconnect_user(online_dir, account["username"], pid_dir=pid_dir,
                                proc_dir=proc_dir, db_path=db_path)
                disabled.append(account["username"])
    # A previous disconnect attempt may have raced a missing PID file or a
    # restarting pppd process. Retry disabled/deleted sessions on every poll
    # until their PPP interfaces disappear.
    retried = []
    for row in blocked_rows:
        username = row["username"]
        disconnect_user(online_dir, username, pid_dir=pid_dir, proc_dir=proc_dir, db_path=db_path)
        retried.append(username)
    return {"counter_updates": updates, "disabled_accounts": disabled,
            "retried_blocked_sessions": retried}


def session_down(db_path, online_dir, iface, sysfs_dir="/sys/class/net", username=None, pppd_pid=None):
    if not re.fullmatch(r"ppp[0-9]+", iface or ""):
        return
    # Without the authenticated peer identity, an interface name alone is not
    # sufficient: Linux can reuse pppN before a delayed down hook runs.
    if not username or not USERNAME_RE.fullmatch(username):
        return
    marker = Path(online_dir) / iface
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT * FROM vpn_sessions WHERE iface=? AND ended_at IS NULL", (iface,)).fetchone()
        # PPP interface names are reusable. Ignore a delayed hook from an older peer.
        if row and row["username"] != username:
            return
        # The authenticated name alone cannot distinguish two consecutive
        # sessions for the same account. pppd's own PID is stable for the
        # lifetime of its ip-down hook and prevents an old hook closing a new
        # session after Linux reuses the pppN interface.
        if row and row["ppp_pid"] is not None:
            try:
                hook_pid = int(pppd_pid)
            except (TypeError, ValueError):
                return
            if hook_pid != row["ppp_pid"]:
                return
        if marker.exists():
            try:
                item = json.loads(marker.read_text(encoding="utf-8"))
                if isinstance(item, dict) and item.get("username") != username:
                    return
                if isinstance(item, dict) and item.get("ppp_pid") is not None:
                    try:
                        if int(pppd_pid) != int(item["ppp_pid"]):
                            return
                    except (TypeError, ValueError):
                        return
            except (OSError, ValueError):
                pass
        counters = _iface_counters(iface, sysfs_dir)
        if row:
            if counters is not None:
                rx_delta = counters[0] - row["last_rx_bytes"] if counters[0] >= row["last_rx_bytes"] else counters[0]
                tx_delta = counters[1] - row["last_tx_bytes"] if counters[1] >= row["last_tx_bytes"] else counters[1]
                c.execute("""UPDATE vpn_sessions SET rx_bytes=rx_bytes+?,tx_bytes=tx_bytes+?,
                    last_rx_bytes=?,last_tx_bytes=?,ended_at=? WHERE id=?""",
                    (rx_delta, tx_delta, counters[0], counters[1], int(time.time()), row["id"]))
                c.execute("UPDATE vpn_accounts SET used_bytes=used_bytes+?,updated_at=? WHERE username=?",
                          (rx_delta + tx_delta, int(time.time()), row["username"]))
            else:
                c.execute("UPDATE vpn_sessions SET ended_at=? WHERE id=?", (int(time.time()), row["id"]))
    try:
        marker.unlink()
    except FileNotFoundError:
        pass

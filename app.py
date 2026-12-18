import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import sqlite3
import time
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Request, Response, UploadFile, File
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel, Field
import l2tp_engine
import openvpn_engine
import sales_engine
import fulfillment
import privileged_client
import gateway

APP_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("MULTIX_DB", str(APP_DIR / "data" / "multix.sqlite3")))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
_default_openvpn_db = (
    "/var/lib/multi-x-openvpn/openvpn.sqlite3"
    if DB_PATH.parent == Path("/var/lib/multi-x")
    else str(DB_PATH.parent / "openvpn.sqlite3")
)
OPENVPN_DB_PATH = Path(os.environ.get("MULTIX_OPENVPN_DB", _default_openvpn_db))
OPENVPN_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
COOKIE_NAME = "multix_session"
SESSION_TTL = 8 * 60 * 60
SECRET = os.environ.get("MULTIX_SESSION_SECRET", "")
COOKIE_SECURE = os.environ.get("MULTIX_COOKIE_SECURE", "1") == "1"
if len(SECRET) < 32:
    raise RuntimeError("MULTIX_SESSION_SECRET must be set to at least 32 characters")

app = FastAPI(title="MULTI-X", version="0.2.0", docs_url=None, redoc_url=None)


def db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=15000")
    return conn


def password_hash(password: str, salt: Optional[bytes] = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
    return base64.urlsafe_b64encode(salt).decode().rstrip("=") + "$" + base64.urlsafe_b64encode(digest).decode().rstrip("=")


def password_verify(password: str, encoded: str) -> bool:
    try:
        salt_part, digest_part = encoded.split("$", 1)
        salt = base64.urlsafe_b64decode(salt_part + "=" * (-len(salt_part) % 4))
        expected = base64.urlsafe_b64decode(digest_part + "=" * (-len(digest_part) % 4))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def init_db():
    with db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS app_settings (
            key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identity TEXT NOT NULL, attempted_at INTEGER NOT NULL, succeeded INTEGER NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS dashboard_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT, sampled_at INTEGER NOT NULL,
            traffic_bytes INTEGER NOT NULL, online_users INTEGER NOT NULL
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_dashboard_samples_time ON dashboard_samples(sampled_at)")
        # Migrate databases created by the first foundation version.
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(audit_events)")}
        if "details" not in cols:
            conn.execute("ALTER TABLE audit_events ADD COLUMN details TEXT NOT NULL DEFAULT ''")
        username = os.environ.get("MULTIX_ADMIN_USER", "").strip()
        password = os.environ.get("MULTIX_ADMIN_PASSWORD", "")
        if username and password and not conn.execute("SELECT 1 FROM admins LIMIT 1").fetchone():
            conn.execute("INSERT INTO admins(username,password_hash,created_at) VALUES(?,?,?)",
                         (username, password_hash(password), int(time.time())))
            conn.execute("INSERT INTO audit_events(actor,action,details,created_at) VALUES(?,?,?,?)",
                         (username, "initial_admin_created", "Bootstrap administrator created", int(time.time())))


@app.on_event("startup")
def startup():
    init_db()
    l2tp_engine.init_schema(DB_PATH)
    openvpn_engine.init_schema(OPENVPN_DB_PATH)
    sales_engine.init_schema(DB_PATH)


def sign(payload: dict) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    mac = hmac.new(SECRET.encode(), raw.encode(), hashlib.sha256).digest()
    sig = base64.urlsafe_b64encode(mac).decode().rstrip("=")
    return raw + "." + sig


def read_session(request: Request):
    token = request.cookies.get(COOKIE_NAME, "")
    try:
        raw, sig = token.split(".", 1)
        expected = base64.urlsafe_b64encode(hmac.new(SECRET.encode(), raw.encode(), hashlib.sha256).digest()).decode().rstrip("=")
        if not hmac.compare_digest(sig, expected):
            raise ValueError("signature")
        payload = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
        if payload.get("exp", 0) < int(time.time()):
            raise ValueError("expired")
        with db() as conn:
            row = conn.execute("SELECT id,username FROM admins WHERE id=?", (payload.get("sub"),)).fetchone()
        if not row:
            raise ValueError("admin")
        return row, payload
    except Exception:
        raise HTTPException(status_code=401, detail="نشست معتبر نیست؛ دوباره وارد شوید")


def current_admin(request: Request):
    return read_session(request)[0]["username"]


def require_csrf(request: Request):
    _, payload = read_session(request)
    supplied = request.headers.get("x-csrf-token", "")
    expected = str(payload.get("csrf", ""))
    if not expected or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=403, detail="درخواست نامعتبر است؛ صفحه را تازه‌سازی کنید")


def audit(actor: str, action: str, details: str = ""):
    with db() as conn:
        conn.execute("INSERT INTO audit_events(actor,action,details,created_at) VALUES(?,?,?,?)",
                     (actor, action, details[:500], int(time.time())))


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    return response


class LoginInput(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)


class PasswordInput(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


class SettingsInput(BaseModel):
    panel_title: str = Field(default="MULTI-X", min_length=1, max_length=80)
    support_contact: str = Field(default="", max_length=160)
    timezone: str = Field(default="Asia/Tehran", min_length=1, max_length=80)
    card_number: str = Field(default="", max_length=32)
    card_holder: str = Field(default="", max_length=100)
    bank_name: str = Field(default="", max_length=80)


def check_login_limit(identity: str):
    now = int(time.time())
    with db() as conn:
        count = conn.execute(
            "SELECT COUNT(*) AS n FROM login_attempts WHERE identity=? AND attempted_at>? AND succeeded=0",
            (identity, now - 900)
        ).fetchone()["n"]
    if count >= 10:
        raise HTTPException(status_code=429, detail="تلاش‌های ورود بیش از حد است؛ ۱۵ دقیقه بعد تلاش کنید")


def record_login(identity: str, succeeded: bool):
    now = int(time.time())
    with db() as conn:
        conn.execute("INSERT INTO login_attempts(identity,attempted_at,succeeded) VALUES(?,?,?)",
                     (identity, now, 1 if succeeded else 0))
        conn.execute("DELETE FROM login_attempts WHERE attempted_at<?", (now - 86400,))


@app.post("/api/auth/login")
def login(data: LoginInput, request: Request, response: Response):
    identity = (request.client.host if request.client else "unknown") + ":" + data.username.strip().lower()
    check_login_limit(identity)
    with db() as conn:
        row = conn.execute("SELECT id,username,password_hash FROM admins WHERE username=?",
                           (data.username.strip(),)).fetchone()
    valid = bool(row and password_verify(data.password, row["password_hash"]))
    record_login(identity, valid)
    if not valid:
        raise HTTPException(status_code=401, detail="نام کاربری یا رمز عبور اشتباه است")
    now = int(time.time())
    csrf = secrets.token_urlsafe(32)
    token = sign({"sub": row["id"], "iat": now, "exp": now + SESSION_TTL, "csrf": csrf})
    audit(row["username"], "admin_login", "Successful administrator login")
    response.set_cookie(COOKIE_NAME, token, httponly=True, secure=COOKIE_SECURE,
                        samesite="strict", max_age=SESSION_TTL, path="/")
    return {"ok": True, "username": row["username"], "csrf_token": csrf}


@app.post("/api/auth/logout")
def logout(request: Request, response: Response):
    require_csrf(request)
    actor = current_admin(request)
    audit(actor, "admin_logout")
    response.delete_cookie(COOKIE_NAME, path="/", httponly=True, secure=COOKIE_SECURE, samesite="strict")
    return {"ok": True}


@app.get("/api/auth/me")
def me(request: Request):
    row, payload = read_session(request)
    return {"username": row["username"], "csrf_token": payload["csrf"]}


@app.get("/api/dashboard")
def dashboard(request: Request):
    username = current_admin(request)
    with db() as conn:
        events = conn.execute("SELECT action,details,created_at FROM audit_events ORDER BY id DESC LIMIT 8").fetchall()
        l2tp_total = conn.execute("SELECT COUNT(*) AS n FROM vpn_accounts").fetchone()["n"]
        l2tp_used = conn.execute("SELECT COALESCE(SUM(used_bytes),0) AS n FROM vpn_accounts").fetchone()["n"]
    with openvpn_engine.connect(OPENVPN_DB_PATH) as conn:
        openvpn_total = conn.execute("SELECT COUNT(*) AS n FROM openvpn_accounts").fetchone()["n"]
        openvpn_used = conn.execute("SELECT COALESCE(SUM(used_bytes),0) AS n FROM openvpn_accounts").fetchone()["n"]
        openvpn_online = conn.execute(
            "SELECT COUNT(DISTINCT username) AS n FROM openvpn_sessions WHERE ended_at IS NULL"
        ).fetchone()["n"]
    online = len(l2tp_engine.active_sessions(DB_PATH)) + int(openvpn_online)
    return {"product": "MULTI-X", "stage": "l2tp-openvpn-accounting", "username": username,
            "accounts_total": int(l2tp_total) + int(openvpn_total),
            "online_sessions": online,
            "traffic_bytes": int(l2tp_used) + int(openvpn_used),
            "recent_events": [dict(x) for x in events]}


def _proc_cpu_times():
    try:
        fields = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
        values = [int(x) for x in fields]
        return sum(values), values[3] + (values[4] if len(values) > 4 else 0)
    except (OSError, ValueError, IndexError):
        return None


def _server_metrics():
    cpu1 = _proc_cpu_times()
    time.sleep(0.10)
    cpu2 = _proc_cpu_times()
    cpu = None
    if cpu1 and cpu2 and cpu2[0] > cpu1[0]:
        cpu = round(max(0, min(100, 100 * (1 - (cpu2[1]-cpu1[1])/(cpu2[0]-cpu1[0])))), 1)
    mem = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, v = line.split(":", 1)
            mem[k] = int(v.strip().split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    total = mem.get("MemTotal", 0)
    used = max(0, total - mem.get("MemAvailable", mem.get("MemFree", 0)))
    try:
        disk = __import__("shutil").disk_usage("/")
    except OSError:
        disk = None
    try:
        uptime = int(float(Path("/proc/uptime").read_text().split()[0]))
    except (OSError, ValueError, IndexError):
        uptime = None
    try:
        load = [round(float(x), 2) for x in Path("/proc/loadavg").read_text().split()[:3]]
    except (OSError, ValueError):
        load = []
    ip = ""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 53))
        ip = sock.getsockname()[0]
    except OSError:
        pass
    finally:
        sock.close()
    return {"hostname": socket.gethostname(), "cpu_percent": cpu,
        "memory_total": total, "memory_used": used,
        "memory_percent": round(100*used/total, 1) if total else None,
        "disk_total": disk.total if disk else 0, "disk_used": disk.used if disk else 0,
        "disk_free": disk.free if disk else 0,
        "disk_percent": round(100*disk.used/disk.total, 1) if disk and disk.total else None,
        "uptime_seconds": uptime, "load_average": load, "local_ip": ip,
        "location": os.environ.get("MULTIX_SERVER_LOCATION", "").strip() or None}


@app.get("/api/dashboard/metrics")
def dashboard_metrics(request: Request):
    current_admin(request)
    now = int(time.time())
    with db() as conn:
        l2tp = conn.execute("SELECT COALESCE(SUM(used_bytes),0) n FROM vpn_accounts").fetchone()["n"]
        last = conn.execute("SELECT sampled_at FROM dashboard_samples ORDER BY sampled_at DESC LIMIT 1").fetchone()
    with openvpn_engine.connect(OPENVPN_DB_PATH) as conn:
        ov = conn.execute("SELECT COALESCE(SUM(used_bytes),0) n FROM openvpn_accounts").fetchone()["n"]
        ov_online = conn.execute("SELECT COUNT(DISTINCT username) n FROM openvpn_sessions WHERE ended_at IS NULL").fetchone()["n"]
    traffic = int(l2tp) + int(ov)
    online = len(l2tp_engine.active_sessions(DB_PATH)) + int(ov_online)
    with db() as conn:
        if not last or now - int(last["sampled_at"]) >= 60:
            conn.execute("INSERT INTO dashboard_samples(sampled_at,traffic_bytes,online_users) VALUES(?,?,?)",
                         (now, traffic, online))
        conn.execute("DELETE FROM dashboard_samples WHERE sampled_at < ?", (now - 86400,))
        samples = conn.execute("SELECT sampled_at,traffic_bytes,online_users FROM dashboard_samples WHERE sampled_at>=? ORDER BY sampled_at",
                               (now - 86400,)).fetchall()
    return {"server": _server_metrics(), "samples": [dict(x) for x in samples],
            "sample_interval_seconds": 60, "history_hours": 24}


@app.get("/api/settings")
def get_settings(request: Request):
    current_admin(request)
    with db() as conn:
        values = {r["key"]: r["value"] for r in conn.execute("SELECT key,value FROM app_settings")}
    return {"panel_title": values.get("panel_title", "MULTI-X"),
            "support_contact": values.get("support_contact", ""),
            "timezone": values.get("timezone", "Asia/Tehran"),
            "card_number": values.get("card_number", ""),
            "card_holder": values.get("card_holder", ""),
            "bank_name": values.get("bank_name", "")}


@app.put("/api/settings")
def put_settings(data: SettingsInput, request: Request):
    require_csrf(request)
    actor = current_admin(request)
    now = int(time.time())
    with db() as conn:
        for key, value in data.model_dump().items():
            conn.execute("""INSERT INTO app_settings(key,value,updated_at) VALUES(?,?,?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at""",
                (key, value.strip(), now))
    audit(actor, "settings_updated", "Panel settings updated")
    return {"ok": True}


@app.post("/api/auth/password")
def change_password(data: PasswordInput, request: Request):
    require_csrf(request)
    row, _ = read_session(request)
    with db() as conn:
        admin = conn.execute("SELECT password_hash FROM admins WHERE id=?", (row["id"],)).fetchone()
        if not password_verify(data.current_password, admin["password_hash"]):
            raise HTTPException(status_code=400, detail="رمز فعلی صحیح نیست")
        conn.execute("UPDATE admins SET password_hash=? WHERE id=?",
                     (password_hash(data.new_password), row["id"]))
    audit(row["username"], "admin_password_changed", "Administrator password changed")
    return {"ok": True}


@app.get("/api/audit")
def get_audit(request: Request, limit: int = 50):
    current_admin(request)
    limit = max(1, min(limit, 200))
    with db() as conn:
        rows = conn.execute("SELECT actor,action,details,created_at FROM audit_events ORDER BY id DESC LIMIT ?",
                            (limit,)).fetchall()
    return {"events": [dict(r) for r in rows]}


PAGE = r"""<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MULTI-X</title><style>
/* MULTI-X crystal UI refresh */
:root{color-scheme:dark;--bg:#080d1b;--panel:#111a30;--muted:#c1cce0;--line:#354365;--gold:#ffd36a}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 12% 0%,#263d78 0,transparent 34%),radial-gradient(ellipse at 90% 15%,#4a1f62 0,transparent 28%),linear-gradient(145deg,#080d1b,#10172a 58%,#0a1020);color:#f7f9ff;font-family:Tahoma,Arial,sans-serif;min-height:100vh}
main{max-width:1540px;margin:auto;padding:26px 20px}.brand{color:#fff;font-size:30px;font-weight:900;letter-spacing:2px;text-shadow:0 3px 18px #42d9ff88}.sub{color:#d0d9ed;margin:8px 0 25px}
.panel{background:linear-gradient(145deg,#1b2946ed,#101a31f2);border:1px solid #53688f;border-radius:22px;padding:22px;box-shadow:0 22px 55px #0008,inset 1px 1px 0 #ffffff20,inset -2px -3px 0 #0005}
.login{max-width:430px;margin:9vh auto}.field{display:block;width:100%;margin:12px 0;padding:14px;border:1px solid #53688f;border-radius:13px;background:#0b1428;color:#fff;font-size:15px}
button{border:1px solid #ffffff45;border-radius:13px;background:linear-gradient(145deg,#ffe28a,#c58b32);color:#17111f;padding:12px 18px;font-weight:900;cursor:pointer;box-shadow:0 6px 0 #80551e,0 12px 22px #0007,inset 1px 1px 0 #fff9;transition:transform .16s,filter .16s}button:hover{transform:translateY(-2px);filter:brightness(1.12)}button:active{transform:translateY(3px);box-shadow:0 2px 0 #80551e}
.err{color:#ffb5c1;min-height:24px}.muted{color:#c1cce0}.shell{display:grid;grid-template-columns:245px minmax(0,1fr);gap:20px;align-items:start}
nav{display:flex;flex-direction:column;gap:12px;padding:10px;border-radius:24px;background:linear-gradient(145deg,#1c2945,#0b1224);border:1px solid #60749b;box-shadow:0 18px 38px #0008,inset 1px 1px 0 #ffffff22}
nav button{min-height:58px;text-align:right;color:#fff;font-size:14px;font-weight:900;border:1px solid #ffffff55;border-radius:16px;box-shadow:0 6px 0 #0007,0 12px 18px #0005,inset 1px 1px 0 #ffffff70,inset -2px -3px 5px #0004;text-shadow:0 1px 2px #0008}
nav button:nth-child(1){background:linear-gradient(145deg,#ff6477,#a91639)}nav button:nth-child(2){background:linear-gradient(145deg,#ff9bd0,#c13d91)}nav button:nth-child(3){background:linear-gradient(145deg,#4debdc,#087f91)}nav button:nth-child(4){background:linear-gradient(145deg,#a88cff,#5638b4)}nav button:nth-child(5){background:linear-gradient(145deg,#67b8ff,#2457b7)}nav button:nth-child(6){background:linear-gradient(145deg,#82e9a1,#20804d)}nav button:nth-child(7){background:linear-gradient(145deg,#ffc56e,#a85a20)}nav button:nth-child(8){background:linear-gradient(145deg,#ffe17a,#9b761c)}nav button.active{outline:3px solid #fff;outline-offset:2px;filter:brightness(1.15);transform:translateY(-2px)}
.content{min-width:0}.top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:16px}.top h2{margin:0 0 5px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:16px;margin:18px 0}
.metric{position:relative;overflow:hidden;border:1px solid #ffffff70;border-radius:20px;padding:19px;background:linear-gradient(145deg,#283b62,#121d37);box-shadow:0 9px 0 #070d1b,0 18px 30px #0007,inset 2px 2px 0 #ffffff40,inset -3px -4px 9px #0006;color:#fff;font-weight:800;min-height:116px}.metric:after{content:'';position:absolute;inset:0;background:linear-gradient(125deg,#ffffff22,transparent 38%,#ffffff08 70%,transparent);pointer-events:none}.metric b{display:block;color:#fff;font-size:29px;margin-top:12px;text-shadow:0 2px 8px #0008}.metric:nth-child(6n+1){background:linear-gradient(145deg,#fa6578,#98213f)}.metric:nth-child(6n+2){background:linear-gradient(145deg,#ff9bd0,#a62e78)}.metric:nth-child(6n+3){background:linear-gradient(145deg,#4be5d6,#087181)}.metric:nth-child(6n+4){background:linear-gradient(145deg,#a68cff,#4b35a4)}.metric:nth-child(6n+5){background:linear-gradient(145deg,#6cbaff,#24529f)}.metric:nth-child(6n){background:linear-gradient(145deg,#82e9a1,#20794b)}
.tag{display:inline-block;border:1px solid #ffffff70;color:#fff;background:linear-gradient(145deg,#334b73,#172541);padding:7px 12px;border-radius:20px;font-size:12px;box-shadow:0 4px 0 #080e1b,inset 1px 1px 0 #ffffff35}.logout{background:linear-gradient(145deg,#ff8b9b,#a92343);color:#fff;border:1px solid #ffffff70}.note{line-height:2;color:#d9e3f5}.row{display:grid;grid-template-columns:1fr 1fr;gap:12px}.row .field{margin:6px 0}section[hidden]{display:none!important}
table{width:100%;border-collapse:separate;border-spacing:0;margin-top:12px;background:#101a30;border:1px solid #52678e;border-radius:14px;overflow:hidden}td,th{padding:12px;border-bottom:1px solid #354565;text-align:right;font-size:13px;color:#f5f7ff}th{background:linear-gradient(145deg,#30466d,#1a2947);font-weight:900}tr:last-child td{border-bottom:0}a{color:#78e8ff}
.dash-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}.dash-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.crystal-box{border:1px solid #ffffff65;border-radius:20px;padding:18px;background:linear-gradient(145deg,#263858dd,#101a30ee);box-shadow:0 8px 0 #070d1b,0 18px 30px #0006,inset 1px 1px 0 #ffffff35,inset -2px -3px 8px #0006;min-width:0}.crystal-box h4{margin:0 0 12px;color:#fff;font-size:16px}.crystal-box p{color:#d5e0f4;line-height:1.9;margin:6px 0}.quick-row{display:flex;gap:9px;flex-wrap:wrap}.quick-row button{margin-top:5px}
@media(max-width:850px){.shell{grid-template-columns:1fr}nav{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}nav button{min-height:54px;padding:10px}.dash-grid{grid-template-columns:1fr}}
@media(max-width:480px){main{padding:16px 10px}.panel{padding:14px}.grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.metric{padding:13px;min-height:100px;font-size:12px}.metric b{font-size:23px}.row{grid-template-columns:1fr}nav button{font-size:12px}}
</style></head><body><main><div class="brand">MULTI-X</div><div class="sub">سامانه مستقل مدیریت سرویس VPN</div>
<section id="login" class="panel login"><h2>ورود مدیر</h2><form id="form"><input class="field" name="username" autocomplete="username" placeholder="نام کاربری" required><input class="field" name="password" type="password" autocomplete="current-password" placeholder="رمز عبور" required><button style="width:100%">ورود امن</button></form><div id="error" class="err"></div></section>
<section id="app" hidden><div class="top"><div><h2>پنل مدیریت</h2><small id="welcome" class="muted"></small></div><span class="tag">مرحله ۱ · پنل مدیریت</span><button class="logout" id="logout">خروج</button></div>
<div class="shell"><nav><button data-page="overview" class="active">نمای کلی</button><button data-page="accounts">اکانت‌های L2TP</button><button data-page="openvpn">اکانت‌های OpenVPN</button><button data-page="sales">فروش و سفارش‌ها</button><button data-page="wireguard">تانل بین‌سروری</button><button data-page="settings">تنظیمات پنل</button><button data-page="audit">گزارش فعالیت</button><button data-page="security">امنیت حساب</button></nav>
<div class="content">
<section id="page-overview" class="panel"><div class="dash-head"><div><h3>داشبورد مدیریتی</h3><p class="note">نمای زنده وضعیت حساب‌ها و سرویس MULTI-X</p></div><span class="tag">وضعیت سامانه</span></div><div class="grid"><div class="metric">کل کاربران<b id="metric-accounts">—</b></div><div class="metric">کاربران آنلاین<b id="metric-online">—</b></div><div class="metric">کاربران آفلاین<b id="metric-offline">—</b></div><div class="metric">کاربران منقضی‌شده<b id="metric-expired">—</b></div><div class="metric">کاربران فعال<b id="metric-active">—</b></div><div class="metric">مصرف کل ثبت‌شده<b id="metric-traffic">—</b></div></div><div class="dash-grid"><div class="crystal-box"><h4>منابع سخت‌افزاری سرور</h4><p id="server-info">در حال دریافت اطلاعات واقعی سرور…</p><div id="resource-bars"></div><p id="server-location" class="muted"></p></div><div class="crystal-box"><h4>نمودار ۲۴ ساعت اخیر</h4><p id="traffic-chart-note">نمونه‌های واقعی هر دقیقه ذخیره می‌شوند؛ تاریخچه به‌مرور تکمیل خواهد شد.</p><div id="traffic-chart"></div><div class="quick-row"><button data-page="accounts">مدیریت کاربران L2TP</button><button data-page="openvpn">مدیریت OpenVPN</button></div></div><div class="crystal-box"><h4>وضعیت کاربران</h4><p id="account-health">در حال دریافت آمار حساب‌ها…</p></div><div class="crystal-box"><h4>موقعیت سرور</h4><p id="location-info">موقعیت جغرافیایی از تنظیمات سرور دریافت نشده است.</p></div></div></section>
<section id="page-accounts" class="panel" hidden><h3>مدیریت اکانت‌های L2TP</h3><p class="note">ساخت و مدیریت حساب‌های CHAP. رمز فقط هنگام ساخت یا فعال‌سازی مجدد نمایش داده می‌شود. محدودیت فنی موتور استاندارد L2TP/pppd: نام کاربری حداکثر ۲۵۵ بایت و رمز MS-CHAPv2 حداکثر ۲۵۶ بایت UTF-8 است؛ ورودی بلندتر پیش از ذخیره رد می‌شود تا رمز بی‌صدا کوتاه نشود.</p><form id="account-form"><div class="row"><input class="field" name="username" placeholder="نام کاربری" required><input class="field" name="password" type="password" placeholder="رمز دلخواه (خالی = تولید خودکار)"><input class="field" name="expiry_days" type="number" min="1" max="3650" placeholder="اعتبار به روز (خالی = بدون تاریخ)" ></div><input class="field" name="quota_gb" type="number" min="0.01" step="0.01" placeholder="حجم به GB (خالی = نامحدود)"><button>ساخت اکانت</button></form><div id="account-result" class="note"></div><div id="accounts-list" class="muted">برای مشاهده فهرست، این بخش را باز کنید.</div></section>
<section id="page-openvpn" class="panel" hidden><h3>مدیریت اکانت‌های OpenVPN</h3><p class="note">برای هر کاربر نام کاربری و رمز مستقل ساخته می‌شود. محدودیت Common Name شصت‌وچهار کاراکتری حذف شده است؛ OpenVPN استاندارد برای هر فیلد ورود سقف ۱۲۷ بایت دارد. تعداد اتصال هم‌زمان، حجم و تاریخ انقضا نیز جداگانه اعمال می‌شوند. فایل تنظیمات کلاینت را دانلود و همراه نام کاربری و رمز به کاربر تحویل دهید.</p><p><a href="/api/openvpn/client-profile" style="color:var(--gold);font-weight:700">دانلود فایل تنظیمات OpenVPN (.ovpn)</a></p><form id="openvpn-account-form"><div class="row"><input class="field" name="username" maxlength="127" pattern="[A-Za-z0-9_.@-]{1,127}" placeholder="نام کاربری" required><input class="field" name="password" type="password" maxlength="127" placeholder="رمز دلخواه (خالی = تولید خودکار)"><input class="field" name="expiry_days" type="number" min="1" max="3650" placeholder="اعتبار به روز (خالی = نامحدود)"></div><div class="row"><input class="field" name="quota_gb" type="number" min="0.01" step="0.01" placeholder="حجم GB (خالی = نامحدود)"><input class="field" name="max_connections" type="number" min="1" max="128" value="1" placeholder="حداکثر اتصال هم‌زمان"></div><button>ساخت حساب OpenVPN</button></form><div id="openvpn-account-result" class="note"></div><div id="openvpn-accounts-list" class="muted">برای مشاهده فهرست، این بخش را باز کنید.</div></section>
<section id="page-sales" class="panel" hidden><h3>فروش و سفارش‌ها</h3><div class="row"><div><h4>تعریف بسته</h4><form id="plan-form"><input class="field" name="name" placeholder="نام بسته" required><input class="field" name="duration_days" type="number" min="1" max="3650" placeholder="مدت (روز)" required><input class="field" name="quota_gb" type="number" min="0.01" step="0.01" placeholder="حجم GB (خالی = نامحدود)"><input class="field" name="price_minor" type="number" min="0" placeholder="قیمت به واحد پول" required><input class="field" name="currency" value="IRR" maxlength="3"><button>ثبت بسته</button></form></div><div><h4>ثبت مشتری</h4><form id="customer-form"><input class="field" name="display_name" placeholder="نام مشتری" required><input class="field" name="telegram_id" placeholder="شناسه عددی تلگرام (اختیاری)"><input class="field" name="telegram_username" placeholder="نام کاربری تلگرام (اختیاری)"><button>ثبت مشتری</button></form></div></div><h4>مدیریت بسته‌ها</h4><div id="plans-list" class="muted"></div><div class="row"><div><h4>ثبت سفارش دستی</h4><form id="order-form"><select class="field" name="customer_id" id="sales-customer" required></select><select class="field" name="plan_id" id="sales-plan" required></select><select class="field" name="renew_username" id="sales-renew-account"><option value="">ساخت سرویس جدید</option></select><select class="field" name="payment_method"><option value="card_transfer">کارت‌به‌کارت</option><option value="gateway">درگاه آنلاین زرین‌پال</option></select><button>ایجاد سفارش</button></form></div><div><h4>ارسال رسید برای سفارش</h4><form id="receipt-form"><input class="field" name="order_id" type="number" min="1" placeholder="شماره سفارش" required><input class="field" name="receipt" type="file" accept="image/jpeg,image/png,image/webp" required><button>ثبت رسید</button></form></div></div><div id="sales-message" class="note"></div><h4>وضعیت سرویس مشتری</h4><button type="button" id="customer-status-load">نمایش وضعیت مشتری انتخاب‌شده</button><div id="customer-status" class="muted"></div><h4>گزارش فروش و دریافتی‌ها</h4><div id="sales-summary" class="metrics"></div><h4>سفارش‌ها</h4><div id="orders-list" class="muted">در حال بارگذاری…</div></section>
<section id="page-wireguard" class="panel" hidden><h3>تانل WireGuard سایت‌به‌سایت</h3><p class="note">این بخش روی همین سرور رابط WireGuard می‌سازد. کلید خصوصی فقط روی سرور ذخیره می‌شود؛ کلید عمومی را در سمت مقابل وارد کنید. پورت UDP را در فایروال ارائه‌دهنده باز کنید. در حالت عبور ترافیک، زیرشبکه واقعی PPP را وارد کنید (محدوده پیش‌فرض نصب 192.168.42.0/24 است)؛ همه کاربران داخل آن زیرشبکه از تونل عبور می‌کنند (انتخاب تک‌اکانت هنوز پیاده‌سازی نشده) و مسیر پیش‌فرض خود سرور تغییر نمی‌کند. در سمت خروجی، حالت «این سرور خروجی اینترنت تونل باشد» را انتخاب کنید، فیلد شبکه‌های سمت مقابل را خالی بگذارید و کارت WAN را مشخص کنید؛ مسیر و قوانین محدود nftables از زیرشبکه انتخابی ساخته می‌شوند. این حالت فعلاً IPv4 است.</p><form id="wg-form"><div class="row"><input class="field" name="interface" value="mx51820" placeholder="نام رابط مثل mx51820" required><input class="field" name="peer_endpoint" placeholder="آدرس سمت مقابل مثل vpn.example.net:51820" required><input class="field" name="peer_public_key" placeholder="کلید عمومی سمت مقابل" required><input class="field" name="local_address" value="10.77.0.1/30" placeholder="IP تونل این سرور/CIDR" required><input class="field" name="peer_address" value="10.77.0.2/30" placeholder="IP تونل سمت مقابل/CIDR" required><input class="field" name="allowed_ips" placeholder="شبکه‌های سمت مقابل با کاما؛ در حالت خروجی خالی بگذارید"><select class="field" name="traffic_mode"><option value="site_to_site">شبکه به شبکه</option><option value="client_egress">عبور ترافیک زیرشبکه L2TP</option><option value="exit_gateway">این سرور خروجی اینترنت تونل باشد</option></select><input class="field" name="source_subnet" value="192.168.42.0/24" placeholder="زیرشبکه کاربران L2TP (حالت عبور یا خروجی)"><input class="field" name="wan_interface" placeholder="نام کارت شبکه اینترنت سرور خروجی، مثل eth0 یا ens3"><input class="field" name="listen_port" type="number" min="1" max="65535" value="51820" placeholder="پورت UDP محلی"><input class="field" name="persistent_keepalive" type="number" min="0" max="65535" value="25" placeholder="Keepalive (ثانیه)"></div><button type="button" id="wg-prepare-key">۱. تولید کلید عمومی این سرور</button><button>۲. ایجاد و فعال‌سازی تانل</button></form><div id="wg-result" class="note"></div><hr><h4>وضعیت رابط</h4><div class="row"><input class="field" id="wg-status-name" value="mx51820" placeholder="نام رابط"><button type="button" id="wg-status-load">بررسی وضعیت</button><button type="button" id="wg-delete">حذف تانل</button></div><div id="wg-status" class="note"></div></section>
<section id="page-settings" class="panel" hidden><h3>تنظیمات پنل</h3><form id="settings-form"><label>عنوان پنل<input class="field" name="panel_title" maxlength="80"></label><label>راه ارتباطی پشتیبانی<input class="field" name="support_contact" maxlength="160" placeholder="آیدی یا راه ارتباطی"></label><label>منطقه زمانی<input class="field" name="timezone" maxlength="80"></label><h4>اطلاعات کارت‌به‌کارت</h4><label>شماره کارت<input class="field" name="card_number" maxlength="32"></label><label>نام صاحب کارت<input class="field" name="card_holder" maxlength="100"></label><label>نام بانک<input class="field" name="bank_name" maxlength="80"></label><button>ذخیره تنظیمات</button></form><div id="settings-msg" class="err"></div></section>
<section id="page-audit" class="panel" hidden><h3>گزارش فعالیت مدیر</h3><div id="audit-list" class="muted">در حال بارگذاری…</div></section>
<section id="page-security" class="panel" hidden><h3>تغییر رمز مدیر</h3><form id="password-form"><input class="field" name="current_password" type="password" autocomplete="current-password" placeholder="رمز فعلی" required><input class="field" name="new_password" type="password" minlength="12" autocomplete="new-password" placeholder="رمز جدید (حداقل ۱۲ کاراکتر)" required><button>تغییر رمز</button></form><div id="password-msg" class="err"></div></section>
</div></div></section></main><script>
let csrf='',dashboardTimer=null;const $=s=>document.querySelector(s),login=$('#login'),app=$('#app');
async function api(url,opts={}){const headers={'Content-Type':'application/json',...(opts.headers||{})};if(csrf)headers['X-CSRF-Token']=csrf;const r=await fetch(url,{credentials:'same-origin',headers,...opts});const d=await r.json().catch(()=>({detail:'پاسخ نامعتبر سرور'}));if(!r.ok)throw new Error(d.detail||'خطا');return d}
function show(user,token){csrf=token;login.hidden=true;app.hidden=false;$('#welcome').textContent='خوش آمدید، '+user;loadDashboard().catch(e=>console.warn(e));if(dashboardTimer)clearInterval(dashboardTimer);dashboardTimer=setInterval(()=>loadDashboard().catch(e=>console.warn(e)),60000)}
function formObj(form){return Object.fromEntries(new FormData(form).entries())}
async function loadCustomerStatus(){const id=$('#sales-customer').value;if(!id){$('#customer-status').textContent='مشتری انتخاب نشده است';return}try{const [ad,od]=await Promise.all([api('/api/sales/customers/'+id+'/accounts'),api('/api/sales/customers/'+id+'/orders?limit=30')]);const status={pending:'در انتظار پرداخت',review:'در انتظار بررسی رسید',paid:'پرداخت‌شده',fulfilling:'در حال تحویل',fulfilled:'تحویل‌شده',rejected:'ردشده',failed:'ناموفق'};const method={card_transfer:'کارت‌به‌کارت',gateway:'درگاه آنلاین'};const accounts=ad.accounts.length?'<h4>سرویس‌های تحویل‌شده</h4><table><thead><tr><th>نام کاربری</th><th>وضعیت</th><th>انقضا</th><th>مصرف</th><th>IP اتصال</th></tr></thead><tbody>'+ad.accounts.map(a=>'<tr><td>'+esc(a.username)+'</td><td>'+(a.enabled?'فعال':'غیرفعال')+' · '+(a.online_sessions?'آنلاین':'آفلاین')+'</td><td>'+(a.expires_at?new Date(a.expires_at*1000).toLocaleString('fa-IR'):'نامحدود')+'</td><td>'+(a.quota_bytes?((a.used_bytes/1073741824).toFixed(2)+' / '+(a.quota_bytes/1073741824).toFixed(2)+' GB'):'نامحدود')+'</td><td>'+esc(a.remote_ips||'—')+'</td></tr>').join('')+'</tbody></table>':'<p>سرویس تحویل‌شده‌ای ثبت نشده است.</p>';const orders=od.orders.length?'<h4>تاریخچه سفارش و تمدید (۳۰ مورد اخیر)</h4><table><thead><tr><th>سفارش</th><th>بسته</th><th>نوع</th><th>مبلغ</th><th>پرداخت</th><th>زمان پرداخت تأییدشده</th><th>سرویس</th><th>تاریخ سفارش</th></tr></thead><tbody>'+od.orders.map(o=>'<tr><td>#'+o.id+' · '+esc(status[o.status]||o.status)+'</td><td>'+esc(o.plan_name)+' · '+o.duration_days+' روز · '+(o.quota_bytes?((o.quota_bytes/1073741824).toFixed(2)+' GB'):'نامحدود')+'</td><td>'+(o.renew_username?'تمدید':'سرویس جدید')+'</td><td>'+Number(o.amount_minor).toLocaleString('fa-IR')+' '+esc(o.currency)+'</td><td>'+esc(method[o.payment_method]||o.payment_method)+(o.receipt_submitted_at?' · رسید ارسال شده':'')+'</td><td>'+(o.paid_at?new Date(o.paid_at*1000).toLocaleString('fa-IR'):'—')+'</td><td>'+esc(o.vpn_username||o.renew_username||'—')+'</td><td>'+new Date(o.created_at*1000).toLocaleString('fa-IR')+'</td></tr>').join('')+'</tbody></table>':'<p>سفارشی برای این مشتری ثبت نشده است.</p>';$('#customer-status').innerHTML=accounts+orders}catch(e){$('#customer-status').textContent=e.message}}
async function loadRenewalTargets(){const id=$('#sales-customer').value;const select=$('#sales-renew-account');if(!id){select.innerHTML='<option value="">ساخت سرویس جدید</option>';return}try{const d=await api('/api/sales/customers/'+id+'/accounts');const seen=new Set();const opts=d.accounts.filter(a=>{if(seen.has(a.username))return false;seen.add(a.username);return true}).map(a=>'<option value="'+esc(a.username)+'">'+esc(a.username)+' · '+(a.enabled?'فعال':'غیرفعال')+'</option>').join('');select.innerHTML='<option value="">ساخت سرویس جدید</option>'+opts}catch(e){select.innerHTML='<option value="">ساخت سرویس جدید</option>';$('#sales-message').textContent='دریافت حساب‌های مشتری ناموفق بود: '+e.message}}
$('#sales-customer').addEventListener('change',loadRenewalTargets);
async function loadSales(){const [p,cust,orders,summary]=await Promise.all([api('/api/sales/plans'),api('/api/sales/customers'),api('/api/sales/orders'),api('/api/sales/summary')]);$('#sales-plan').innerHTML=p.plans.filter(x=>x.active).map(x=>'<option value="'+x.id+'">'+esc(x.name)+' · '+x.duration_days+' روز · '+x.price_minor+' '+esc(x.currency)+'</option>').join('');$('#plans-list').innerHTML=p.plans.length?'<table><thead><tr><th>بسته</th><th>مدت</th><th>حجم</th><th>قیمت</th><th>وضعیت فروش</th><th>عملیات</th></tr></thead><tbody>'+p.plans.map(x=>'<tr><td>'+esc(x.name)+'</td><td>'+x.duration_days+' روز</td><td>'+(x.quota_bytes?((x.quota_bytes/1073741824).toFixed(2)+' GB'):'نامحدود')+'</td><td>'+Number(x.price_minor).toLocaleString('fa-IR')+' '+esc(x.currency)+'</td><td>'+(x.active?'فعال':'متوقف')+'</td><td><button data-plan-active="'+x.id+'" data-active="'+(!x.active)+'">'+(x.active?'توقف فروش':'فعال‌سازی فروش')+'</button></td></tr>').join('')+'</tbody></table>':'<p>بسته‌ای تعریف نشده است.</p>';$('#order-form').elements.payment_method.innerHTML='<option value="card_transfer">کارت‌به‌کارت</option>'+(p.gateway_enabled?'<option value="gateway">درگاه آنلاین زرین‌پال</option>':'');$('#sales-customer').innerHTML=cust.customers.map(x=>'<option value="'+x.id+'">'+esc(x.display_name||x.telegram_id||('مشتری '+x.id))+' · #'+x.id+'</option>').join('');await loadRenewalTargets();const recon=summary.gateway_reconciliation||{counts:{},items:[]};const reconLabels={stale_pending:'پرداخت معلق بیش از ۱۵ دقیقه',paid_without_event:'سفارش پرداخت‌شده بدون رویداد ثبت‌شده',event_without_paid:'رویداد پرداخت بدون وضعیت پرداخت‌شده'};const reconHtml=recon.items.length?'<table><thead><tr><th>سفارش</th><th>مورد نیازمند بررسی</th><th>وضعیت فعلی</th><th>مبلغ</th><th>آخرین تغییر</th></tr></thead><tbody>'+recon.items.map(x=>'<tr><td>#'+x.order_id+'</td><td>'+esc(reconLabels[x.issue]||x.issue)+'</td><td>'+esc(x.status)+'</td><td>'+Number(x.amount_minor).toLocaleString('fa-IR')+' '+esc(x.currency)+'</td><td>'+new Date(x.updated_at*1000).toLocaleString('fa-IR')+'</td></tr>').join('')+'</tbody></table>':'<p>مورد مغایرت یا پرداخت معلقی شناسایی نشده است.</p>';const reconCount=Object.values(recon.counts||{}).reduce((a,b)=>a+Number(b||0),0);const dailyRows=summary.daily_collected_revenue_utc||[];const dailyHtml=dailyRows.length?'<table><thead><tr><th>روز UTC</th><th>ارز</th><th>روش پرداخت</th><th>تعداد</th><th>مبلغ تأییدشده</th></tr></thead><tbody>'+dailyRows.map(x=>'<tr><td>'+esc(x.day_utc)+'</td><td>'+esc(x.currency)+'</td><td>'+esc(x.payment_method)+'</td><td>'+x.orders_count+'</td><td>'+Number(x.amount_minor).toLocaleString('fa-IR')+'</td></tr>').join('')+'</tbody></table>':'<p>در ۳۰ روز اخیر دریافتی ثبت‌شده‌ای نیست.</p>';$('#sales-summary').innerHTML='<div class="metrics"><div class="metric"><span>رسیدهای در انتظار بررسی</span><b>'+Number(summary.manual_review_queue||0).toLocaleString('fa-IR')+'</b></div>'+Object.entries(summary.orders_by_status).map(([k,v])=>'<div class="metric"><span>'+esc(k)+'</span><b>'+v+'</b></div>').join('')+summary.collected_revenue.map(x=>'<div class="metric"><span>دریافتی '+esc(x.currency)+' · '+esc(x.payment_method)+'</span><b>'+Number(x.amount_minor).toLocaleString('fa-IR')+'</b><small>'+x.orders_count+' سفارش</small></div>').join('')+'<div class="metric"><span>تصمیم‌های بررسی رسید</span><b>تأیید: '+Number((summary.payment_review_decisions||{}).approved||0).toLocaleString('fa-IR')+' · رد: '+Number((summary.payment_review_decisions||{}).rejected||0).toLocaleString('fa-IR')+'</b></div><div class="metric" style="grid-column:1/-1"><span>تطبیق پرداخت آنلاین · '+reconCount+' مورد نیازمند بررسی</span>'+reconHtml+'</div><div class="metric" style="grid-column:1/-1"><span>دریافتی روزانه ۳۰ روز اخیر (تاریخ UTC)</span>'+dailyHtml+'</div><div class="metric"><span>مشتری‌ها</span><b>'+summary.customers+'</b></div><div class="metric"><span>بسته‌های فعال</span><b>'+summary.active_plans+'</b></div></div>';const orderStatus={pending:'در انتظار پرداخت',review:'در انتظار بررسی رسید',paid:'پرداخت‌شده',fulfilling:'در حال تحویل',fulfilled:'تحویل‌شده',rejected:'ردشده',failed:'ناموفق'};$('#orders-list').innerHTML=orders.orders.length?'<table><thead><tr><th>سفارش</th><th>مشتری</th><th>بسته</th><th>مبلغ</th><th>وضعیت</th><th>رسید و بررسی مدیر</th><th>عملیات</th></tr></thead><tbody>'+orders.orders.map(o=>'<tr><td>#'+o.id+'</td><td>'+esc(o.display_name||'')+'</td><td>'+esc(o.plan_name)+'</td><td>'+Number(o.amount_minor).toLocaleString('fa-IR')+' '+esc(o.currency)+'</td><td>'+esc(orderStatus[o.status]||o.status)+'</td><td>'+(o.receipt_submitted_at?('رسید: '+new Date(o.receipt_submitted_at*1000).toLocaleString('fa-IR')):'—')+(o.review_decision?'<br>تصمیم: '+(o.review_decision==='approved'?'تأیید':'رد')+' · '+esc(o.reviewed_by||'مدیر')+(o.review_note?' · '+esc(o.review_note):''):'')+'</td><td>'+(o.status==='review'?'<button data-sales-act="approve" data-id="'+o.id+'">تأیید و تحویل</button> <button data-sales-act="reject" data-id="'+o.id+'">رد</button> <button data-sales-act="receipt" data-id="'+o.id+'">مشاهده رسید</button>':(o.status==='paid'?'<button data-sales-act="approve" data-id="'+o.id+'">تلاش مجدد برای تحویل</button>':(o.status==='pending'&&o.payment_method==='gateway'?'<button data-sales-act="gateway" data-id="'+o.id+'">ساخت لینک پرداخت</button>':'—')))+'</td></tr>').join('')+'</tbody></table>':'<p>سفارشی ثبت نشده است.</p>'}
function humanBytes(n){const u=['B','KB','MB','GB','TB'];let v=Number(n||0),i=0;while(v>=1024&&i<u.length-1){v/=1024;i++}return v.toFixed(1)+' '+u[i]}
function drawHistory(samples){const el=$('#traffic-chart');if(!samples||samples.length<2){el.innerHTML='<p class="muted">نمودار پس از ثبت حداقل دو نمونه زمانی نمایش داده می‌شود. ثبت خودکار هر دقیقه ادامه دارد.</p>';return}const w=640,h=190,p=28;const vals=samples.map(x=>Number(x.traffic_bytes||0));const lo=Math.min(...vals),span=Math.max(1,Math.max(...vals)-lo);const pts=vals.map((v,i)=>(p+i*(w-2*p)/(vals.length-1)).toFixed(1)+','+(h-p-(v-lo)/span*(h-2*p)).toFixed(1)).join(' ');const online=samples.map(x=>Number(x.online_users||0));const maxOnline=Math.max(1,...online);const pts2=online.map((v,i)=>(p+i*(w-2*p)/(online.length-1)).toFixed(1)+','+(h-p-v/maxOnline*(h-2*p)).toFixed(1)).join(' ');el.innerHTML='<svg viewBox="0 0 '+w+' '+h+'" style="width:100%;height:auto" role="img" aria-label="تاریخچه واقعی مصرف و کاربران آنلاین"><path d="M'+p+' '+p+'V'+(h-p)+'H'+(w-p)+'" fill="none" stroke="#7184a9"/><polyline points="'+pts+'" fill="none" stroke="#4debdc" stroke-width="3"/><polyline points="'+pts2+'" fill="none" stroke="#ff9bd0" stroke-width="2" stroke-dasharray="5 4"/><text x="'+p+'" y="17" fill="#dbe7ff" font-size="11">مصرف تجمعی</text><text x="'+(w-p)+'" y="17" text-anchor="end" fill="#ffb5dc" font-size="11">کاربران آنلاین</text></svg><p class="muted">آخرین نمونه: '+new Date(samples[samples.length-1].sampled_at*1000).toLocaleString('fa-IR')+' · '+samples.length+' نمونه</p>'}
async function loadDashboard(){const [d,a,o,m]=await Promise.all([api('/api/dashboard'),api('/api/vpn/accounts'),api('/api/openvpn/accounts'),api('/api/dashboard/metrics')]);const rows=[...(a.accounts||[]),...(o.accounts||[])];const now=Math.floor(Date.now()/1000);const online=rows.filter(x=>x.online).length;const expired=rows.filter(x=>x.expires_at&&Number(x.expires_at)<=now).length;const active=rows.filter(x=>x.enabled&&(!x.expires_at||Number(x.expires_at)>now)&&!(x.quota_bytes&&Number(x.used_bytes)>=Number(x.quota_bytes))).length;const offline=Math.max(0,rows.length-online);const fmt=n=>Number(n||0).toLocaleString('fa-IR');$('#metric-accounts').textContent=fmt(rows.length);$('#metric-online').textContent=fmt(online);$('#metric-offline').textContent=fmt(offline);$('#metric-expired').textContent=fmt(expired);$('#metric-active').textContent=fmt(active);$('#metric-traffic').textContent=humanBytes(d.traffic_bytes);$('#account-health').textContent='کل: '+fmt(rows.length)+' · آنلاین: '+fmt(online)+' · آفلاین: '+fmt(offline)+' · منقضی: '+fmt(expired)+' · فعال: '+fmt(active);const s=m.server||{};const dur=s.uptime_seconds==null?'نامشخص':Math.floor(s.uptime_seconds/86400)+' روز و '+Math.floor(s.uptime_seconds%86400/3600)+' ساعت';$('#server-info').textContent='میزبان: '+(s.hostname||'—')+' · IP محلی: '+(s.local_ip||'—')+' · uptime: '+dur+' · load: '+((s.load_average||[]).join(' / ')||'—');$('#server-location').textContent=s.location?'موقعیت تنظیم‌شده: '+s.location:'موقعیت جغرافیایی تنظیم نشده است؛ برای تعیین دقیق، مقدار MULTIX_SERVER_LOCATION را در فایل محیطی سرور وارد کنید.';const bar=(name,v)=>'<p>'+name+': '+(v==null?'نامشخص':v+'%')+'</p><div style="height:10px;border-radius:20px;background:#0a1224;border:1px solid #7184a9;overflow:hidden"><div style="height:100%;width:'+Math.max(0,Math.min(100,Number(v)||0))+'%;background:linear-gradient(90deg,#4debdc,#a68cff,#ff9bd0)"></div></div>';$('#resource-bars').innerHTML=bar('CPU',s.cpu_percent)+bar('RAM',s.memory_percent)+bar('دیسک',s.disk_percent)+'<p>RAM مصرفی: '+humanBytes(s.memory_used)+' / '+humanBytes(s.memory_total)+' · فضای آزاد دیسک: '+humanBytes(s.disk_free)+'</p>';drawHistory(m.samples||[])}
async function loadAccounts(){const d=await api('/api/vpn/accounts');const rows=d.accounts;$('#accounts-list').innerHTML=rows.length?'<table><thead><tr><th>کاربر</th><th>وضعیت</th><th>نشست‌های فعال</th><th>مصرف</th><th>اعتبار</th><th>عملیات</th></tr></thead><tbody>'+rows.map(a=>'<tr><td>'+esc(a.username)+'</td><td>'+(a.enabled?'فعال':'غیرفعال')+' · '+(a.online?'آنلاین':'آفلاین')+'</td><td>'+(a.sessions&&a.sessions.length?a.sessions.map(s=>esc(s.remote_ip||'IP نامشخص')+' · '+esc(s.iface||'')+' · '+(s.connected_at?new Date(Number(s.connected_at)*1000).toLocaleString('fa-IR'):'')).join('<br>'):'—')+'</td><td>'+((a.used_bytes/1073741824).toFixed(2))+' / '+(a.quota_bytes?((a.quota_bytes/1073741824).toFixed(2))+' GB':'نامحدود')+'</td><td>'+(a.expires_at?new Date(a.expires_at*1000).toLocaleDateString('fa-IR'):'نامحدود')+'</td><td><button data-act="toggle" data-user="'+esc(a.username)+'" data-enabled="'+(!a.enabled)+'">'+(a.enabled?'غیرفعال‌سازی':'فعال‌سازی')+'</button> <button data-act="renew" data-user="'+esc(a.username)+'">تمدید / تنظیم حجم</button> <button data-act="delete" data-user="'+esc(a.username)+'">حذف</button></td></tr>').join('')+'</tbody></table>':'<p>هنوز اکانتی ساخته نشده است.</p>'}
async function loadOpenVPNAccounts(){const d=await api('/api/openvpn/accounts');const rows=d.accounts;$('#openvpn-accounts-list').innerHTML=rows.length?'<table><thead><tr><th>کاربر</th><th>وضعیت</th><th>اتصال‌های فعال</th><th>مصرف</th><th>اعتبار</th><th>سقف اتصال</th><th>عملیات</th></tr></thead><tbody>'+rows.map(a=>'<tr><td>'+esc(a.username)+'</td><td>'+(a.enabled?'فعال':'غیرفعال')+' · '+(a.online?'آنلاین':'آفلاین')+'</td><td>'+(a.sessions&&a.sessions.length?a.sessions.map(s=>esc(s.remote_address)+' · '+new Date(Number(s.connected_at)*1000).toLocaleString('fa-IR')).join('<br>'):'—')+'</td><td>'+((a.used_bytes/1073741824).toFixed(2))+' / '+(a.quota_bytes?((a.quota_bytes/1073741824).toFixed(2))+' GB':'نامحدود')+'</td><td>'+(a.expires_at?new Date(a.expires_at*1000).toLocaleDateString('fa-IR'):'نامحدود')+'</td><td>'+a.max_connections+'</td><td><button data-ov-act="toggle" data-user="'+esc(a.username)+'" data-enabled="'+(!a.enabled)+'">'+(a.enabled?'غیرفعال‌سازی':'فعال‌سازی')+'</button> <button data-ov-act="renew" data-user="'+esc(a.username)+'">تمدید / حجم</button> <button data-ov-act="delete" data-user="'+esc(a.username)+'">حذف</button></td></tr>').join('')+'</tbody></table>':'<p>هنوز حساب OpenVPN ساخته نشده است.</p>'}
async function loadSettings(){const d=await api('/api/settings');for(const [k,v] of Object.entries(d))$('#settings-form').elements[k].value=v}
async function loadAudit(){const d=await api('/api/audit');$('#audit-list').innerHTML='<table><thead><tr><th>مدیر</th><th>عملیات</th><th>جزئیات</th><th>زمان</th></tr></thead><tbody>'+d.events.map(x=>'<tr><td>'+esc(x.actor)+'</td><td>'+esc(x.action)+'</td><td>'+esc(x.details||'')+'</td><td>'+new Date(x.created_at*1000).toLocaleString('fa-IR')+'</td></tr>').join('')+'</tbody></table>'}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
document.querySelectorAll('nav button').forEach(b=>b.addEventListener('click',async()=>{document.querySelectorAll('nav button').forEach(x=>x.classList.toggle('active',x===b));document.querySelectorAll('.content>section').forEach(x=>x.hidden=x.id!=='page-'+b.dataset.page);if(b.dataset.page==='settings')await loadSettings();if(b.dataset.page==='audit')await loadAudit();if(b.dataset.page==='accounts')await loadAccounts();if(b.dataset.page==='openvpn')await loadOpenVPNAccounts();if(b.dataset.page==='sales')await loadSales();if(b.dataset.page==='wireguard')$('#wg-status-name').focus()}));
document.querySelectorAll('.quick-row button[data-page]').forEach(b=>b.addEventListener('click',()=>{const target=document.querySelector('nav button[data-page="'+b.dataset.page+'"]');if(target)target.click()}));
$('#form').addEventListener('submit',async e=>{e.preventDefault();$('#error').textContent='';try{const d=await api('/api/auth/login',{method:'POST',body:JSON.stringify(formObj(e.target))});show(d.username,d.csrf_token)}catch(x){$('#error').textContent=x.message}});
$('#plan-form').addEventListener('submit',async e=>{e.preventDefault();const v=formObj(e.target);const body={name:v.name,duration_days:Number(v.duration_days),price_minor:Number(v.price_minor),currency:v.currency||'IRR'};if(v.quota_gb)body.quota_bytes=Math.floor(Number(v.quota_gb)*1073741824);try{await api('/api/sales/plans',{method:'POST',body:JSON.stringify(body)});e.target.reset();$('#sales-message').textContent='بسته ثبت شد';await loadSales()}catch(x){$('#sales-message').textContent=x.message}});
$('#customer-form').addEventListener('submit',async e=>{e.preventDefault();try{await api('/api/sales/customers',{method:'POST',body:JSON.stringify(formObj(e.target))});e.target.reset();$('#sales-message').textContent='مشتری ثبت شد';await loadSales()}catch(x){$('#sales-message').textContent=x.message}});
$('#customer-status-load').addEventListener('click',loadCustomerStatus);
$('#plans-list').addEventListener('click',async e=>{const b=e.target.closest('button[data-plan-active]');if(!b)return;const id=b.dataset.planActive,active=b.dataset.active==='true';try{await api('/api/sales/plans/'+id+'/active',{method:'POST',body:JSON.stringify({active})});$('#sales-message').textContent=active?'بسته برای فروش فعال شد.':'فروش بسته متوقف شد؛ سفارش‌های قبلی دست‌نخورده باقی ماندند.';await loadSales()}catch(x){$('#sales-message').textContent=x.message}});
$('#order-form').addEventListener('submit',async e=>{e.preventDefault();const v=formObj(e.target);try{const d=await api('/api/sales/orders',{method:'POST',body:JSON.stringify({customer_id:Number(v.customer_id),plan_id:Number(v.plan_id),payment_method:v.payment_method,renew_username:v.renew_username||null})});if(v.payment_method==='gateway'){const p=await api('/api/sales/orders/'+d.order.id+'/gateway/start',{method:'POST'});$('#sales-message').innerHTML='لینک پرداخت سفارش #'+d.order.id+' ساخته شد: <a href="'+esc(p.payment_url)+'" target="_blank" rel="noopener">رفتن به درگاه امن</a>'}else{$('#sales-message').textContent='سفارش #'+d.order.id+' ساخته شد؛ منتظر رسید است.'}await loadSales()}catch(x){$('#sales-message').textContent=x.message}});
$('#receipt-form').addEventListener('submit',async e=>{e.preventDefault();const fd=new FormData(e.target);const id=fd.get('order_id');try{const r=await fetch('/api/sales/orders/'+id+'/receipt',{method:'POST',credentials:'same-origin',headers:{'X-CSRF-Token':csrf},body:fd});const d=await r.json();if(!r.ok)throw new Error(d.detail||'خطا');$('#sales-message').textContent='رسید سفارش #'+id+' ثبت شد.';e.target.reset();await loadSales()}catch(x){$('#sales-message').textContent=x.message}});
$('#orders-list').addEventListener('click',async e=>{const b=e.target.closest('button[data-sales-act]');if(!b)return;const id=b.dataset.id,act=b.dataset.salesAct;try{if(act==='receipt'){window.open('/api/sales/orders/'+id+'/receipt','_blank');return}if(act==='gateway'){const p=await api('/api/sales/orders/'+id+'/gateway/start',{method:'POST'});$('#sales-message').innerHTML='لینک پرداخت آماده است: <a href="'+esc(p.payment_url)+'" target="_blank" rel="noopener">رفتن به درگاه امن</a>';return}let opts={method:'POST'};if(act==='reject'){const note=window.prompt('علت رد رسید را وارد کنید (اختیاری، حداکثر ۵۰۰ نویسه):','');if(note===null)return;opts.body=JSON.stringify({note:note.slice(0,500)})}const d=await api('/api/sales/orders/'+id+'/'+act,opts);$('#sales-message').textContent=act==='approve'?'سرویس ساخته شد · '+d.username+' · رمز یک‌بارنمایش: '+d.password:'سفارش رد شد';await loadSales()}catch(x){$('#sales-message').textContent=x.message}});
$('#account-form').addEventListener('submit',async e=>{e.preventDefault();$('#account-result').textContent='';const v=formObj(e.target);const body={username:v.username,password:v.password||null};if(v.expiry_days)body.expires_at=Math.floor(Date.now()/1000)+Number(v.expiry_days)*86400;if(v.quota_gb)body.quota_bytes=Math.floor(Number(v.quota_gb)*1073741824);try{const d=await api('/api/vpn/accounts',{method:'POST',body:JSON.stringify(body)});$('#account-result').textContent='اکانت ساخته شد · نام کاربری: '+d.credentials.username+' · رمز یک‌بارنمایش: '+d.credentials.password;e.target.reset();await loadAccounts()}catch(x){$('#account-result').textContent=x.message}});
$('#openvpn-account-form').addEventListener('submit',async e=>{e.preventDefault();$('#openvpn-account-result').textContent='';const v=formObj(e.target);const body={username:v.username,password:v.password||null,max_connections:Number(v.max_connections||1)};if(v.expiry_days)body.expiry_days=Number(v.expiry_days);if(v.quota_gb)body.quota_gb=Number(v.quota_gb);try{const d=await api('/api/openvpn/accounts',{method:'POST',body:JSON.stringify(body)});$('#openvpn-account-result').textContent='حساب ساخته شد · نام کاربری: '+d.credentials.username+' · رمز یک‌بارنمایش: '+d.credentials.password+' · حداکثر اتصال هم‌زمان: '+d.credentials.max_connections+' · فایل .ovpn را جداگانه دانلود کنید.';e.target.reset();e.target.elements.max_connections.value='1';await loadOpenVPNAccounts()}catch(x){$('#openvpn-account-result').textContent=x.message}});
$('#openvpn-accounts-list').addEventListener('click',async e=>{const b=e.target.closest('button[data-ov-act]');if(!b)return;const u=b.dataset.user,act=b.dataset.ovAct;try{if(act==='delete'){if(!confirm('حساب OpenVPN '+u+' حذف شود؟'))return;await api('/api/openvpn/accounts/'+encodeURIComponent(u),{method:'DELETE'})}else if(act==='renew'){const days=prompt('چند روز به اعتبار اضافه شود؟','30');if(days===null)return;const n=Number(days);if(!Number.isInteger(n)||n<1||n>3650)throw new Error('تعداد روز باید بین ۱ تا ۳۶۵۰ باشد');const quota=prompt('حجم جدید به GB (خالی = بدون تغییر؛ عدد 0 = نامحدود)','');const payload={add_days:n,reset_usage:confirm('مصرف قبلی صفر شود؟')};if(quota!==null&&quota.trim()!==''){const gb=Number(quota);if(!Number.isFinite(gb)||gb<0)throw new Error('حجم نامعتبر است');if(gb===0)payload.clear_quota=true;else payload.quota_gb=gb}await api('/api/openvpn/accounts/'+encodeURIComponent(u)+'/renew',{method:'POST',body:JSON.stringify(payload)})}else{await api('/api/openvpn/accounts/'+encodeURIComponent(u)+'/enabled',{method:'POST',body:JSON.stringify({enabled:b.dataset.enabled==='true'})})}await loadOpenVPNAccounts()}catch(x){$('#openvpn-account-result').textContent=x.message}});
$('#accounts-list').addEventListener('click',async e=>{const b=e.target.closest('button[data-act]');if(!b)return;const u=b.dataset.user,act=b.dataset.act;try{if(act==='delete'){if(!confirm('اکانت '+u+' حذف شود؟'))return;await api('/api/vpn/accounts/'+encodeURIComponent(u),{method:'DELETE'})}else if(act==='renew'){const days=prompt('چند روز به اعتبار اضافه شود؟','30');if(days===null)return;const n=Number(days);if(!Number.isInteger(n)||n<1||n>3650)throw new Error('تعداد روز باید بین ۱ تا ۳۶۵۰ باشد');const quota=prompt('حجم کل جدید به GB (خالی = بدون تغییر حجم فعلی؛ برای نامحدود عدد 0 وارد کنید)','');const payload={add_days:n,reset_usage:confirm('مصرف قبلی صفر شود؟')};if(quota!==null&&quota.trim()!==''){const gb=Number(quota);if(!Number.isFinite(gb)||gb<0)throw new Error('حجم نامعتبر است');if(gb===0){payload.quota_bytes=null;payload.clear_quota=true}else{payload.quota_bytes=Math.floor(gb*1073741824)}}await api('/api/vpn/accounts/'+encodeURIComponent(u)+'/renew',{method:'POST',body:JSON.stringify(payload)})}else{const d=await api('/api/vpn/accounts/'+encodeURIComponent(u)+'/enabled',{method:'POST',body:JSON.stringify({enabled:b.dataset.enabled==='true'})});if(d.password)$('#account-result').textContent='رمز جدید یک‌بارنمایش برای '+u+': '+d.password}await loadAccounts()}catch(x){$('#account-result').textContent=x.message}});

$('#wg-prepare-key').addEventListener('click',async()=>{const name=$('#wg-form').elements.interface.value.trim();$('#wg-result').textContent='در حال تولید کلید امن…';try{const d=await api('/api/wireguard/keys/'+encodeURIComponent(name),{method:'POST',body:'{}'});$('#wg-result').textContent='کلید عمومی این سرور (قابل ارسال به مدیر سرور مقابل): '+d.public_key+' · کلید خصوصی فقط روی همین سرور ذخیره شده است. در سرور مقابل نیز همین مرحله را اجرا کنید.'}catch(x){$('#wg-result').textContent=x.message}});
$('#wg-form').addEventListener('submit',async e=>{e.preventDefault();const v=formObj(e.target);const config={interface:v.interface,peer_endpoint:v.peer_endpoint,peer_public_key:v.peer_public_key,local_address:v.local_address,peer_address:v.peer_address,allowed_ips:v.allowed_ips.split(',').map(x=>x.trim()).filter(Boolean),traffic_mode:v.traffic_mode,source_subnet:v.source_subnet.trim(),wan_interface:v.wan_interface.trim(),listen_port:Number(v.listen_port),persistent_keepalive:Number(v.persistent_keepalive)};$('#wg-result').textContent='در حال ساخت و فعال‌سازی…';try{const d=await api('/api/wireguard/tunnels',{method:'POST',body:JSON.stringify(config)});$('#wg-status-name').value=d.interface;$('#wg-result').textContent='تانل فعال شد. کلید عمومی این سمت (برای ثبت در سرور مقابل): '+d.public_key+' · فایل محرمانه: '+d.config_path+' · وضعیت: '+d.status;$('#wg-form').elements.peer_public_key.value='';}catch(x){$('#wg-result').textContent=x.message}});
$('#wg-status-load').addEventListener('click',async()=>{const name=$('#wg-status-name').value.trim();try{const d=await api('/api/wireguard/tunnels/'+encodeURIComponent(name));const labels={down:'رابط خاموش است',interface_down:'رابط خاموش است',no_peer:'هیچ Peer ثبت نشده',waiting_for_handshake:'رابط روشن است؛ هنوز Handshake دریافت نشده',connected:'Handshake اخیر دریافت شده',stale:'Handshake قدیمی است؛ ارتباط ممکن است قطع باشد'};let lines=['رابط: '+d.interface,'وضعیت رابط: '+(d.status==='up'?'روشن':'خاموش'),'وضعیت ارتباط: '+(labels[d.peer_state]||d.peer_state)];for(const p of (d.peers||[])){lines.push('Peer endpoint: '+(p.endpoint||'هنوز مشخص نیست'),'آخرین Handshake: '+(p.latest_handshake?new Date(p.latest_handshake*1000).toLocaleString():'هرگز دریافت نشده'),'سن Handshake: '+(p.handshake_age_seconds===null?'—':p.handshake_age_seconds+' ثانیه'),'دریافت: '+p.rx_bytes+' بایت','ارسال: '+p.tx_bytes+' بایت','AllowedIPs: '+p.allowed_ips.join(', '))}$('#wg-status').textContent=lines.join('\n')}catch(x){$('#wg-status').textContent=x.message}});
$('#wg-delete').addEventListener('click',async()=>{const name=$('#wg-status-name').value.trim();if(!confirm('تانل '+name+' حذف شود؟'))return;try{const d=await api('/api/wireguard/tunnels/'+encodeURIComponent(name),{method:'DELETE'});$('#wg-status').textContent='تانل حذف شد: '+d.interface}catch(x){$('#wg-status').textContent=x.message}});

$('#settings-form').addEventListener('submit',async e=>{e.preventDefault();$('#settings-msg').textContent='';try{await api('/api/settings',{method:'PUT',body:JSON.stringify(formObj(e.target))});$('#settings-msg').textContent='تنظیمات ذخیره شد'}catch(x){$('#settings-msg').textContent=x.message}});
$('#password-form').addEventListener('submit',async e=>{e.preventDefault();$('#password-msg').textContent='';try{await api('/api/auth/password',{method:'POST',body:JSON.stringify(formObj(e.target))});e.target.reset();$('#password-msg').textContent='رمز عبور تغییر کرد'}catch(x){$('#password-msg').textContent=x.message}});
$('#logout').addEventListener('click',async()=>{try{await api('/api/auth/logout',{method:'POST'});}finally{csrf='';app.hidden=true;login.hidden=false}});
api('/api/auth/me').then(d=>show(d.username,d.csrf_token)).catch(()=>{});
</script></body></html>"""


@app.get("/", response_class=HTMLResponse)
def home():
    return HTMLResponse(PAGE)


@app.get("/health")
def health():
    return {"status": "ok", "service": "multi-x"}


class AccountCreateInput(BaseModel):
    username: str = Field(min_length=1)
    password: Optional[str] = None
    expires_at: Optional[int] = None
    quota_bytes: Optional[int] = Field(default=None, gt=0)


class AccountRenewInput(BaseModel):
    add_days: int = Field(ge=1, le=3650)
    quota_bytes: Optional[int] = Field(default=None, gt=0)
    clear_quota: bool = False
    reset_usage: bool = False


class AccountEnabledInput(BaseModel):
    enabled: bool


def l2tp_paths():
    return (os.environ.get("MULTIX_CHAP_SECRETS", "/etc/ppp/chap-secrets"),
            os.environ.get("MULTIX_ONLINE_DIR", "/run/l2tp-online"))


def require_linux_root():
    if os.name != "posix" or not Path("/proc").exists():
        raise HTTPException(status_code=503, detail="L2TP engine requires Linux")
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise HTTPException(status_code=503, detail="L2TP account changes require root privileges")


@app.get("/api/vpn/accounts")
def vpn_accounts(request: Request):
    current_admin(request)
    accounts = l2tp_engine.list_accounts(DB_PATH)
    online = l2tp_engine.active_sessions(DB_PATH)
    online_names = {}
    for item in online:
        online_names.setdefault(item["username"], []).append(item)
    for account in accounts:
        sessions = online_names.get(account["username"], [])
        account["online"] = bool(sessions)
        account["sessions"] = sessions
    return {"accounts": accounts}


@app.post("/api/vpn/accounts")
def vpn_account_create(data: AccountCreateInput, request: Request):
    require_csrf(request)
    try:
        result = privileged_client.request("create", username=data.username,
            password=data.password, expires_at=data.expires_at, quota_bytes=data.quota_bytes)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "vpn_account_created", data.username)
    return {"ok": True, "credentials": result,
            "warning": "Password is shown once. Save it now; MULTI-X stores only its verifier in the database."}


@app.post("/api/vpn/accounts/{username}/renew")
def vpn_account_renew(username: str, data: AccountRenewInput, request: Request):
    require_csrf(request)
    try:
        result = l2tp_engine.renew_account(DB_PATH, username, add_days=data.add_days,
            quota_bytes=(0 if data.clear_quota else data.quota_bytes), reset_usage=data.reset_usage)
    except l2tp_engine.L2TPError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "vpn_account_renewed", username)
    return {"ok": True, **result}


@app.post("/api/vpn/accounts/{username}/enabled")
def vpn_account_enabled(username: str, data: AccountEnabledInput, request: Request):
    require_csrf(request)
    try:
        result = privileged_client.request("enabled", username=username, enabled=data.enabled)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "vpn_account_enabled" if data.enabled else "vpn_account_disabled", username)
    return {"ok": True, "password": result["password"],
            "disconnected_interfaces": result["disconnected_interfaces"]}


@app.delete("/api/vpn/accounts/{username}")
def vpn_account_delete(username: str, request: Request):
    require_csrf(request)
    try:
        result = privileged_client.request("delete", username=username)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "vpn_account_deleted", username)
    return {"ok": True, **result}



class OpenVPNAccountCreateInput(BaseModel):
    username: str = Field(min_length=1, max_length=127, pattern=r"^[A-Za-z0-9_.@-]+$")
    password: Optional[str] = Field(default=None, max_length=127)
    expiry_days: Optional[int] = Field(default=None, ge=1, le=3650)
    quota_gb: Optional[float] = Field(default=None, ge=0.01)
    max_connections: int = Field(default=1, ge=1, le=128)


class OpenVPNAccountRenewInput(BaseModel):
    add_days: int = Field(ge=1, le=3650)
    quota_gb: Optional[float] = Field(default=None, gt=0)
    clear_quota: bool = False
    reset_usage: bool = False


class OpenVPNAccountEnabledInput(BaseModel):
    enabled: bool


def openvpn_management_path():
    return os.environ.get("MULTIX_OPENVPN_MANAGEMENT", "/run/multi-x-openvpn/mgmt.sock")


@app.get("/api/openvpn/accounts")
def openvpn_accounts(request: Request):
    current_admin(request)
    accounts = openvpn_engine.list_accounts(OPENVPN_DB_PATH)
    with openvpn_engine.connect(OPENVPN_DB_PATH) as conn:
        rows = conn.execute("""SELECT username,remote_address,connected_at,rx_bytes,tx_bytes
            FROM openvpn_sessions WHERE ended_at IS NULL ORDER BY connected_at""").fetchall()
    active = {}
    for row in rows:
        active.setdefault(row["username"], []).append(dict(row))
    for account in accounts:
        account["sessions"] = active.get(account["username"], [])
        account["online"] = bool(account["sessions"])
    return {"accounts": accounts}


@app.post("/api/openvpn/accounts")
def openvpn_account_create(data: OpenVPNAccountCreateInput, request: Request):
    require_csrf(request)
    expires_at = int(time.time()) + data.expiry_days * 86400 if data.expiry_days else None
    quota_bytes = int(data.quota_gb * 1073741824) if data.quota_gb else None
    try:
        result = openvpn_engine.create_account(
            OPENVPN_DB_PATH, data.username, data.password, expires_at=expires_at,
            quota_bytes=quota_bytes, max_connections=data.max_connections,
        )
    except openvpn_engine.OpenVPNError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "openvpn_account_created", data.username)
    return {"ok": True, "credentials": result,
            "warning": "OpenVPN password is shown once. Save it now; only a salted verifier is stored."}


@app.post("/api/openvpn/accounts/{username}/renew")
def openvpn_account_renew(username: str, data: OpenVPNAccountRenewInput, request: Request):
    require_csrf(request)
    quota_bytes = 0 if data.clear_quota else (
        int(data.quota_gb * 1073741824) if data.quota_gb else None
    )
    try:
        result = openvpn_engine.renew_account(
            OPENVPN_DB_PATH, username, add_days=data.add_days,
            quota_bytes=quota_bytes, reset_usage=data.reset_usage,
        )
    except openvpn_engine.OpenVPNError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "openvpn_account_renewed", username)
    return {"ok": True, **result}


@app.post("/api/openvpn/accounts/{username}/enabled")
def openvpn_account_enabled(username: str, data: OpenVPNAccountEnabledInput, request: Request):
    require_csrf(request)
    try:
        result = openvpn_engine.set_enabled(OPENVPN_DB_PATH, username, data.enabled)
    except openvpn_engine.OpenVPNError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    disconnected = False if data.enabled else openvpn_engine.disconnect_user(openvpn_management_path(), username, OPENVPN_DB_PATH)
    audit(current_admin(request), "openvpn_account_enabled" if data.enabled else "openvpn_account_disabled", username)
    return {"ok": True, **result, "disconnect_requested": disconnected}


@app.delete("/api/openvpn/accounts/{username}")
def openvpn_account_delete(username: str, request: Request):
    require_csrf(request)
    openvpn_engine.disconnect_user(openvpn_management_path(), username, OPENVPN_DB_PATH)
    try:
        result = openvpn_engine.delete_account(OPENVPN_DB_PATH, username)
    except openvpn_engine.OpenVPNError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "openvpn_account_deleted", username)
    return {"ok": True, **result}


@app.get("/api/openvpn/client-profile")
def openvpn_client_profile(request: Request):
    current_admin(request)
    profile = Path(os.environ.get(
        "MULTIX_OPENVPN_CLIENT_PROFILE", "/etc/multi-x/openvpn/client-template.ovpn"
    ))
    if not profile.is_file():
        raise HTTPException(status_code=503, detail="OpenVPN client profile is not installed")
    return FileResponse(
        profile, media_type="application/x-openvpn-profile",
        filename="multi-x-client.ovpn",
    )


class WireGuardCreateInput(BaseModel):
    interface: str = Field(min_length=3, max_length=7)
    peer_endpoint: str = Field(min_length=3, max_length=253)
    peer_public_key: str = Field(min_length=40, max_length=50)
    local_address: str = Field(min_length=3, max_length=64)
    peer_address: str = Field(min_length=3, max_length=64)
    allowed_ips: list[str] = Field(default_factory=list, max_length=32)
    traffic_mode: str = Field(default="site_to_site", max_length=32)
    source_subnet: str = Field(default="", max_length=64)
    wan_interface: str = Field(default="", max_length=15)
    listen_port: int = Field(default=51820, ge=1, le=65535)
    persistent_keepalive: int = Field(default=25, ge=0, le=65535)


@app.post("/api/wireguard/keys/{interface}")
def wireguard_prepare_key(interface: str, request: Request):
    require_csrf(request)
    try:
        result = privileged_client.request("wireguard_prepare_key", interface=interface)
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "wireguard_key_prepared", interface)
    return result


@app.post("/api/wireguard/tunnels")
def wireguard_create(data: WireGuardCreateInput, request: Request):
    require_csrf(request)
    try:
        result = privileged_client.request("wireguard_create", config=data.model_dump())
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "wireguard_tunnel_created", data.interface)
    return {"ok": True, **result}


@app.get("/api/wireguard/tunnels/{interface}")
def wireguard_status(interface: str, request: Request):
    current_admin(request)
    try:
        return privileged_client.request("wireguard_status", interface=interface)
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/api/wireguard/tunnels/{interface}")
def wireguard_delete(interface: str, request: Request):
    require_csrf(request)
    try:
        result = privileged_client.request("wireguard_delete", interface=interface)
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "wireguard_tunnel_deleted", interface)
    return {"ok": True, **result}


class PlanInput(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    duration_days: int = Field(ge=1, le=3650)
    quota_bytes: Optional[int] = Field(default=None, gt=0)
    price_minor: int = Field(ge=0)
    currency: str = Field(default="IRR", min_length=3, max_length=3)


class PlanActiveInput(BaseModel):
    active: bool


class CustomerInput(BaseModel):
    display_name: str = Field(default="", max_length=120)
    telegram_id: Optional[str] = Field(default=None, max_length=64)
    telegram_username: Optional[str] = Field(default=None, max_length=64)


class OrderInput(BaseModel):
    customer_id: int = Field(gt=0)
    plan_id: int = Field(gt=0)
    payment_method: str
    renew_username: Optional[str] = Field(default=None, min_length=1)


@app.get("/api/sales/plans")
def sales_plans(request: Request):
    current_admin(request)
    return {"plans": sales_engine.list_plans(DB_PATH),
            "gateway_enabled": bool(os.environ.get("MULTIX_ZARINPAL_MERCHANT_ID"))}


@app.post("/api/sales/plans")
def sales_plan_create(data: PlanInput, request: Request):
    require_csrf(request)
    try:
        result = sales_engine.create_plan(DB_PATH, data.name, data.duration_days,
            data.quota_bytes, data.price_minor, data.currency)
    except sales_engine.SalesError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "sales_plan_created", data.name)
    return {"ok": True, "plan": result}


@app.post("/api/sales/plans/{plan_id}/active")
def sales_plan_set_active(plan_id: int, data: PlanActiveInput, request: Request):
    require_csrf(request)
    try:
        plan = sales_engine.set_plan_active(DB_PATH, plan_id, data.active)
    except sales_engine.SalesError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    audit(current_admin(request), "sales_plan_activated" if data.active else "sales_plan_deactivated", str(plan_id))
    return {"ok": True, "plan": plan}


@app.get("/api/sales/customers")
def sales_customers(request: Request):
    current_admin(request)
    return {"customers": sales_engine.list_customers(DB_PATH)}


@app.post("/api/sales/customers")
def sales_customer_create(data: CustomerInput, request: Request):
    require_csrf(request)
    try:
        customer = sales_engine.upsert_customer(DB_PATH, data.telegram_id,
            data.telegram_username, data.display_name)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Could not create customer")
    audit(current_admin(request), "sales_customer_created", str(customer["id"]))
    return {"ok": True, "customer": customer}


@app.get("/api/sales/summary")
def sales_summary(request: Request):
    current_admin(request)
    return sales_engine.sales_summary(DB_PATH)


@app.get("/api/sales/customers/{customer_id}/accounts")
def sales_customer_accounts(customer_id: int, request: Request):
    current_admin(request)
    with sales_engine.connect(DB_PATH) as conn:
        exists = conn.execute("SELECT 1 FROM customers WHERE id=?", (customer_id,)).fetchone()
    if not exists:
        raise HTTPException(status_code=404, detail="Customer not found")
    return {"accounts": sales_engine.customer_accounts(DB_PATH, customer_id)}


@app.get("/api/sales/customers/{customer_id}/orders")
def sales_customer_orders(customer_id: int, request: Request, limit: int = 20):
    current_admin(request)
    try:
        return {"orders": sales_engine.customer_orders(DB_PATH, customer_id, limit)}
    except sales_engine.SalesError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/sales/orders")
def sales_orders(request: Request, limit: int = 100):
    current_admin(request)
    return {"orders": sales_engine.list_orders(DB_PATH, limit)}


@app.post("/api/sales/orders")
def sales_order_create(data: OrderInput, request: Request):
    require_csrf(request)
    if data.payment_method == "gateway" and not os.environ.get("MULTIX_ZARINPAL_MERCHANT_ID"):
        raise HTTPException(status_code=503, detail="درگاه آنلاین هنوز پیکربندی نشده است")
    try:
        order = sales_engine.create_order(DB_PATH, data.customer_id, data.plan_id,
            data.payment_method, renew_username=data.renew_username)
    except sales_engine.SalesError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "sales_order_created", str(order["id"]))
    return {"ok": True, "order": order}


@app.post("/api/sales/orders/{order_id}/receipt")
async def sales_receipt_upload(order_id: int, request: Request, receipt: UploadFile = File(...)):
    require_csrf(request)
    allowed = {"image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp"}
    suffix = allowed.get(receipt.content_type or "")
    if not suffix:
        raise HTTPException(status_code=415, detail="Only JPEG, PNG or WebP receipt images are accepted")
    raw = await receipt.read(5 * 1024 * 1024 + 1)
    if not raw or len(raw) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Receipt must be between 1 byte and 5 MB")
    import hashlib
    signatures = {
        "image/png": raw.startswith(bytes.fromhex("89504e470d0a1a0a")),
        "image/jpeg": raw.startswith(bytes.fromhex("ffd8ff")),
        "image/webp": len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP",
    }
    if not signatures.get(receipt.content_type or "", False):
        raise HTTPException(status_code=415, detail="Uploaded file content does not match its image type")
    digest = hashlib.sha256(raw).hexdigest()
    root = Path(os.environ.get("MULTIX_RECEIPTS_DIR", "/var/lib/multi-x/receipts"))
    folder = root / str(order_id)
    try:
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(root, 0o700)
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(folder, 0o700)
        stored = folder / (secrets.token_hex(16) + suffix)
        stored.write_bytes(raw)
        os.chmod(stored, 0o600)
        result = sales_engine.attach_receipt(DB_PATH, order_id, str(stored), digest)
    except sales_engine.SalesError as exc:
        try:
            stored.unlink()
        except (UnboundLocalError, OSError):
            pass
        raise HTTPException(status_code=400, detail=str(exc))
    except OSError:
        raise HTTPException(status_code=500, detail="Could not securely store receipt")
    audit(current_admin(request), "payment_receipt_submitted", str(order_id))
    return {"ok": True, **result, "sha256": digest}


@app.get("/api/sales/orders/{order_id}/receipt")
def sales_receipt_view(order_id: int, request: Request):
    current_admin(request)
    path = sales_engine.get_receipt_path(DB_PATH, order_id)
    if not path or not Path(path).is_file():
        raise HTTPException(status_code=404, detail="Receipt not found")
    suffix = Path(path).suffix.lower()
    media_types = {".jpg": "image/jpeg", ".jpeg": "image/jpeg",
                   ".png": "image/png", ".webp": "image/webp"}
    media_type = media_types.get(suffix)
    if not media_type:
        raise HTTPException(status_code=415, detail="Unsupported stored receipt format")
    return FileResponse(path, media_type=media_type,
        headers={"Content-Disposition": f'inline; filename="order-{order_id}-receipt{suffix}"',
                 "X-Content-Type-Options": "nosniff"})


@app.post("/api/sales/orders/{order_id}/approve")
def sales_order_approve(order_id: int, request: Request):
    require_csrf(request)
    try:
        order = sales_engine.get_order(DB_PATH, order_id)
        if not order:
            raise HTTPException(status_code=404, detail="Order not found")
        if order["payment_method"] == "card_transfer":
            sales_engine.approve_manual(DB_PATH, order_id, reviewer=current_admin(request))
        result = privileged_client.request("fulfill", order_id=order_id)
    except sales_engine.SalesError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "sales_order_fulfilled", str(order_id))
    return {"ok": True, **result,
            "warning": "Save these credentials now; the password is shown once."}


@app.post("/api/sales/orders/{order_id}/reject")
async def sales_order_reject(order_id: int, request: Request):
    require_csrf(request)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    note = str(payload.get("note", ""))[:500] if isinstance(payload, dict) else ""
    actor = current_admin(request)
    try:
        result = sales_engine.reject_manual(DB_PATH, order_id, reviewer=actor, note=note)
    except sales_engine.SalesError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(actor, "sales_order_rejected", f"order={order_id}; reason={note}" if note else str(order_id))
    return {"ok": True, **result}


@app.post("/api/sales/orders/{order_id}/gateway/start")
async def sales_gateway_start(order_id: int, request: Request):
    require_csrf(request)
    merchant = os.environ.get("MULTIX_ZARINPAL_MERCHANT_ID", "")
    public_url = os.environ.get("MULTIX_PUBLIC_URL", "").rstrip("/")
    if not public_url.startswith("https://"):
        raise HTTPException(status_code=503, detail="A public HTTPS panel URL is required for online payment")
    try:
        result = await gateway.start_zarinpal(DB_PATH, order_id, merchant,
            public_url + "/api/payments/zarinpal/callback",
            sandbox=os.environ.get("MULTIX_ZARINPAL_SANDBOX", "0") == "1")
    except gateway.GatewayError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except sales_engine.SalesError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    audit(current_admin(request), "gateway_payment_started", str(order_id))
    return {"ok": True, **result}


@app.get("/api/payments/zarinpal/callback", response_class=HTMLResponse)
async def zarinpal_callback(request: Request):
    authority = request.query_params.get("Authority", "")
    status = request.query_params.get("Status", "").upper()
    if not authority or len(authority) > 128:
        return HTMLResponse("<h2>شناسه پرداخت معتبر نیست.</h2>", status_code=400)
    order = sales_engine.get_order_by_authority(DB_PATH, authority)
    if not order:
        return HTMLResponse("<h2>سفارش پرداخت پیدا نشد.</h2>", status_code=404)
    if status != "OK":
        # A browser redirect is not authoritative proof of failure either.
        # Keep the order pending so a delayed/ambiguous provider settlement can be reconciled.
        return HTMLResponse("<h2>وضعیت پرداخت از سمت درگاه تأیید نشد. اگر مبلغ کسر شده، سفارش را برای بررسی نگه دارید و با پشتیبانی تماس بگیرید.</h2>")
    merchant = os.environ.get("MULTIX_ZARINPAL_MERCHANT_ID", "")
    try:
        await gateway.verify_zarinpal(DB_PATH, authority, merchant,
            sandbox=os.environ.get("MULTIX_ZARINPAL_SANDBOX", "0") == "1")
        latest = sales_engine.get_order(DB_PATH, order["id"])
        if latest["status"] == "fulfilled":
            return HTMLResponse("<h2>این پرداخت قبلاً تأیید و سرویس تحویل شده است.</h2>")
        if latest["status"] == "fulfilling":
            return HTMLResponse("<h2>پرداخت تأیید شده و تحویل سرویس در حال انجام است.</h2>")
        result = privileged_client.request("fulfill", order_id=order["id"])
        telegram_token = os.environ.get("MULTIX_TELEGRAM_BOT_TOKEN", "")
        with sales_engine.connect(DB_PATH) as conn:
            customer = conn.execute("""SELECT cu.telegram_id FROM orders o
                JOIN customers cu ON cu.id=o.customer_id WHERE o.id=?""", (order["id"],)).fetchone()
        if telegram_token and customer and customer["telegram_id"]:
            import httpx
            message = (f'پرداخت تأیید شد.\nنام کاربری: {result["username"]}\n'
                       f'رمز عبور: {result["password"]}\nرمز را در جای امن ذخیره کنید.')
            try:
                async with httpx.AsyncClient(timeout=10) as client:
                    await client.post(f"https://api.telegram.org/bot{telegram_token}/sendMessage",
                        json={"chat_id": int(customer["telegram_id"]), "text": message})
            except httpx.HTTPError:
                pass
        safe_user = __import__("html").escape(result["username"])
        safe_pass = __import__("html").escape(result["password"])
        page = ("<!doctype html><html lang='fa' dir='rtl'><meta charset='utf-8'>"
                "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                "<title>تحویل سرویس MULTI-X</title><body style='font-family:Tahoma;background:#101010;color:#eee;padding:30px'>"
                "<h2>پرداخت تأیید شد؛ سرویس شما آماده است.</h2>"
                f"<p>نام کاربری: <b>{safe_user}</b></p><p>رمز عبور: <b>{safe_pass}</b></p>"
                "<p>این رمز فقط همین‌بار نمایش داده می‌شود؛ آن را ذخیره کنید.</p></body></html>")
        response = HTMLResponse(page)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response
    except (gateway.GatewayError, sales_engine.SalesError, RuntimeError) as exc:
        return HTMLResponse("<h2>تأیید یا تحویل پرداخت کامل نشد. پشتیبانی را مطلع کنید.</h2>", status_code=400)

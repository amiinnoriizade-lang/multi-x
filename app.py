import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

APP_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("MULTIX_DB", str(APP_DIR / "data" / "multix.sqlite3")))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
COOKIE_NAME = "multix_session"
SESSION_TTL = 8 * 60 * 60
SECRET = os.environ.get("MULTIX_SESSION_SECRET", "")
if len(SECRET) < 32:
    raise RuntimeError("MULTIX_SESSION_SECRET must be set to at least 32 characters")

app = FastAPI(title="MULTI-X", version="0.1.0", docs_url=None, redoc_url=None)


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return base64.urlsafe_b64encode(salt).decode().rstrip("=") + "$" + base64.urlsafe_b64encode(digest).decode().rstrip("=")


def password_verify(password: str, encoded: str) -> bool:
    try:
        salt_part, digest_part = encoded.split("$", 1)
        salt = base64.urlsafe_b64decode(salt_part + "=" * (-len(salt_part) % 4))
        expected = base64.urlsafe_b64decode(digest_part + "=" * (-len(digest_part) % 4))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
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
            created_at INTEGER NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS app_meta (
            key TEXT PRIMARY KEY, value TEXT NOT NULL
        )""")
        username = os.environ.get("MULTIX_ADMIN_USER", "").strip()
        password = os.environ.get("MULTIX_ADMIN_PASSWORD", "")
        if username and password and not conn.execute("SELECT 1 FROM admins LIMIT 1").fetchone():
            conn.execute("INSERT INTO admins(username,password_hash,created_at) VALUES(?,?,?)",
                         (username, password_hash(password), int(time.time())))
            conn.execute("INSERT INTO audit_events(actor,action,created_at) VALUES(?,?,?)",
                         (username, "initial_admin_created", int(time.time())))


@app.on_event("startup")
def startup():
    init_db()


def sign(payload: dict) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    mac = hmac.new(SECRET.encode(), raw.encode(), hashlib.sha256).digest()
    sig = base64.urlsafe_b64encode(mac).decode().rstrip("=")
    return raw + "." + sig


def current_admin(request: Request):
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
            row = conn.execute("SELECT username FROM admins WHERE id=?", (payload.get("sub"),)).fetchone()
        if not row:
            raise ValueError("admin")
        return row["username"]
    except Exception:
        raise HTTPException(status_code=401, detail="Authentication required")


class LoginInput(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)


@app.post("/api/auth/login")
def login(data: LoginInput, response: Response):
    with db() as conn:
        row = conn.execute("SELECT id,username,password_hash FROM admins WHERE username=?",
                           (data.username.strip(),)).fetchone()
        if not row or not password_verify(data.password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid username or password")
        now = int(time.time())
        token = sign({"sub": row["id"], "iat": now, "exp": now + SESSION_TTL})
        conn.execute("INSERT INTO audit_events(actor,action,created_at) VALUES(?,?,?)",
                     (row["username"], "admin_login", now))
    response.set_cookie(COOKIE_NAME, token, httponly=True, secure=os.environ.get("MULTIX_COOKIE_SECURE", "1") == "1",
                        samesite="strict", max_age=SESSION_TTL, path="/")
    return {"ok": True, "username": row["username"]}


@app.post("/api/auth/logout")
def logout(response: Response):
    response.delete_cookie(COOKIE_NAME, path="/", httponly=True, samesite="strict")
    return {"ok": True}


@app.get("/api/auth/me")
def me(request: Request):
    return {"username": current_admin(request)}


@app.get("/api/dashboard")
def dashboard(request: Request):
    username = current_admin(request)
    with db() as conn:
        events = conn.execute("SELECT action,created_at FROM audit_events ORDER BY id DESC LIMIT 8").fetchall()
    return {"product": "MULTI-X", "stage": "panel-foundation", "username": username,
            "accounts_total": None, "online_sessions": None, "traffic_bytes": None,
            "recent_events": [dict(x) for x in events]}


PAGE = r"""<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MULTI-X</title><style>
:root{color-scheme:dark;--bg:#090909;--panel:#151515;--gold:#d8b45a;--muted:#a9a39a;--line:#393126}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 15% 0%,#302414 0,transparent 38%),var(--bg);color:#f5f0e5;font-family:Tahoma,Arial,sans-serif;min-height:100vh}
main{max-width:1120px;margin:auto;padding:32px 20px}.brand{color:var(--gold);font-size:30px;font-weight:800;letter-spacing:2px}.sub{color:var(--muted);margin:8px 0 28px}
.panel{background:linear-gradient(145deg,#1b1a17,#111);border:1px solid var(--line);border-radius:18px;padding:24px;box-shadow:0 18px 60px #0008}
.login{max-width:430px;margin:9vh auto}.field{display:block;width:100%;margin:12px 0;padding:14px;border:1px solid #55472e;border-radius:10px;background:#0d0d0d;color:#fff;font-size:15px}
button{border:0;border-radius:10px;background:linear-gradient(100deg,#a77b27,var(--gold));color:#17120a;padding:13px 20px;font-weight:800;cursor:pointer;width:100%}
.err{color:#ff8585;min-height:24px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:16px;margin:20px 0}
.metric{border:1px solid var(--line);border-radius:14px;padding:20px;background:#111}.metric b{display:block;color:var(--gold);font-size:24px;margin-top:12px}
.tag{display:inline-block;border:1px solid #70582c;color:var(--gold);padding:6px 10px;border-radius:20px;font-size:12px}
small{color:var(--muted)}.top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.logout{width:auto;background:#29251d;color:#eee;border:1px solid var(--line)}.note{line-height:2;color:#c9c1b2}
</style></head><body><main><div class="brand">MULTI-X</div><div class="sub">مدیریت مستقل سرویس VPN</div>
<section id="login" class="panel login"><h2>ورود مدیر</h2><form id="form"><input class="field" name="username" autocomplete="username" placeholder="نام کاربری" required><input class="field" name="password" type="password" autocomplete="current-password" placeholder="رمز عبور" required><button>ورود امن</button></form><div id="error" class="err"></div></section>
<section id="dashboard" hidden><div class="top"><div><h2>داشبورد مدیریت</h2><small id="welcome"></small></div><span class="tag">مرحله ۱ · هسته پنل</span><button class="logout" id="logout">خروج</button></div>
<div class="grid"><div class="metric">کل اکانت‌ها<b>در مرحله بعد</b></div><div class="metric">اتصالات آنلاین<b>در مرحله بعد</b></div><div class="metric">مصرف ترافیک<b>در مرحله بعد</b></div></div>
<div class="panel"><h3>وضعیت توسعه</h3><p class="note">هسته ورود مدیر و نشست امن فعال است. مرحله بعد، اتصال موتور واقعی L2TP و مدیریت اکانت‌هاست. تا قبل از پیاده‌سازی، هیچ آمار یا وضعیت ساختگی نمایش داده نمی‌شود.</p></div></section>
</main><script>
const login=document.querySelector('#login'),dash=document.querySelector('#dashboard'),err=document.querySelector('#error');
async function api(url,opts={}){const r=await fetch(url,{credentials:'same-origin',headers:{'Content-Type':'application/json'},...opts});if(!r.ok)throw new Error((await r.json().catch(()=>({detail:'خطا'}))).detail||'خطا');return r.json()}
function show(user){login.hidden=true;dash.hidden=false;document.querySelector('#welcome').textContent='خوش آمدید، '+user}
document.querySelector('#form').addEventListener('submit',async e=>{e.preventDefault();err.textContent='';const f=new FormData(e.target);try{const d=await api('/api/auth/login',{method:'POST',body:JSON.stringify({username:f.get('username'),password:f.get('password')})});show(d.username)}catch(x){err.textContent=x.message}});
document.querySelector('#logout').addEventListener('click',async()=>{await api('/api/auth/logout',{method:'POST'});dash.hidden=true;login.hidden=false});
api('/api/auth/me').then(d=>show(d.username)).catch(()=>{});
</script></body></html>"""


@app.get("/", response_class=HTMLResponse)
def home():
    return HTMLResponse(PAGE)


@app.get("/health")
def health():
    return {"status": "ok", "service": "multi-x"}

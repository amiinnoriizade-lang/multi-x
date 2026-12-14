# MULTI-X

Standalone L2TP account management and VPN sales platform.

## Current implementation status

**Stages 1–3 — development foundations implemented; clean-server acceptance testing remains pending.**

The repository now contains an initial FastAPI application (app.py) with:
- A responsive Persian RTL black-and-gold login/dashboard interface.
- Admin login backed by PBKDF2-HMAC-SHA256 password hashes.
- Signed, HttpOnly, SameSite=Strict session cookies.
- SQLite storage for administrators, audit events, L2TP accounts, and PPP sessions.
- Authenticated dashboard API and a health endpoint.
- L2TP account API and Persian management screen are present: create, list, renew, enable/disable, delete.
- The account adapter writes only its requested CHAP entry and preserves unrelated lines; account passwords are shown once and only a verifier is stored in the MULTI-X database.
- PPP up/down hook scripts and a systemd accounting worker are included. The worker samples per-interface sysfs byte counters, stores per-session totals, and disables expired or exhausted accounts.
- These L2TP components have automated unit/API tests, but are not yet installed or validated against a live strongSwan/xl2tpd/pppd host. No installer is provided yet.

This is an initial code foundation, not a finished or production-ready panel. It has not yet passed a full install, browser, security, or VPS test. No installer is provided yet.

## Project goals and implementation order

1. **Core web panel:** authentication, dashboard, navigation, settings, audit log.
2. **L2TP/IPsec engine:** create, list, renew, disable, enable, and delete accounts; enforce expiry and quota.
3. **Live state and accounting:** online/offline sessions, traffic usage, session termination.
4. **Sales backend:** customers, products, plans, pricing, orders, receipts, and reports.
5. **Telegram bot:** catalog, ordering, payment, delivery, renewals, and customer status using the same backend.
6. **Payments:** manual card-to-card receipt review and verified online gateway webhooks, with idempotent fulfillment.
7. **Clean-server installer and operations:** Ubuntu validation, isolated services, backups, logs, health checks, and repeatable installation tests.
8. **WireGuard site-to-site traffic tunnel:** only after the panel and core VPN lifecycle are complete.

Do not skip ahead to the tunnel while stages 1–7 are unfinished.

## Run the development foundation

Target Python 3.10+.

~~~bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export MULTIX_SESSION_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
export MULTIX_ADMIN_USER="admin"
export MULTIX_ADMIN_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
uvicorn app:app --host 127.0.0.1 --port 8765
~~~

The generated administrator password is printed by the shell command only if you explicitly add an echo; store it securely. For local HTTP development only, set MULTIX_COOKIE_SECURE=0. In deployment, keep secure cookies enabled behind HTTPS. The app refuses to start without a sufficiently long session secret. The first admin is created only when the database has no administrator and both bootstrap environment variables are set.

## Isolation and safety

MULTI-X is a new standalone deployment intended for a clean, dedicated server. The future installer must refuse to overwrite an existing panel installation or reuse existing VPN service configuration by default. It must not connect to, alter, or restart services on another server. Use a separate hostname, database, credentials, ports, and systemd services.

## Payment rules

- A receipt image or customer-submitted transaction reference is not proof of payment by itself. Card-to-card orders remain pending until an authorized administrator verifies and approves them.
- Online gateway orders are fulfilled only after server-side verification with the payment provider; never trust a browser redirect or client-supplied success flag.
- Both payment paths use one fulfillment pipeline to prevent duplicate account creation.
- Never store full card security codes or expose payment-provider secrets to the Telegram bot.

## WireGuard site-to-site tunnel (future stage)

The tunnel connects two servers so selected VPN-client traffic can enter one server and exit through the other. It is intentionally deferred until the core panel and account lifecycle are complete.

See [docs/WIREGUARD-SITE-TO-SITE.md](docs/WIREGUARD-SITE-TO-SITE.md) for intended behavior and safety requirements.

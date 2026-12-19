> [!CAUTION]
> **در حال اقدام و بازسازی — لطفاً فعلاً نصب نکنید.** این پروژه در حال بازسازی و تکمیل است؛ تا اعلام انتشار نسخه پایدار، آن را نصب یا روی سرور عملیاتی اجرا نکنید.
>
> **UNDER RECONSTRUCTION — PLEASE DO NOT INSTALL.** This project is being rebuilt. Do not install or deploy it on a production server until a stable release is explicitly announced.

---

# MULTI-X

[English](README.md) | [فارسی](README.fa.md)

Standalone L2TP/IPsec and OpenVPN account management and VPN sales platform.

## Current implementation status

**Development status: web panel, L2TP account APIs, accounting hooks, sales/payment foundations, Telegram bot, and an initial installer exist. Production acceptance is NOT complete; clean-server and live L2TP/OpenVPN client tests remain pending.**

The repository now contains an initial FastAPI application (app.py) with:
- A responsive Persian RTL black-and-gold login/dashboard interface.
- Admin login backed by PBKDF2-HMAC-SHA256 password hashes.
- Signed, HttpOnly, SameSite=Strict session cookies.
- SQLite storage for administrators, audit events, L2TP accounts, and PPP sessions.
- Authenticated dashboard API and a health endpoint.
- L2TP account API and Persian management screen are present: create, list, renew, enable/disable, delete.
- The account adapter writes only its requested CHAP entry and preserves unrelated lines; account passwords are shown once and only a verifier is stored in the MULTI-X database. Stock pppd/MS-CHAPv2 limits usernames to 255 UTF-8 bytes and passwords to 256 UTF-8 bytes; larger values are rejected to prevent silent truncation and authentication mismatches.
- PPP up/down hook scripts and a systemd accounting worker are included. The worker samples per-interface sysfs byte counters every two seconds, stores per-session totals, and disables expired or exhausted accounts. Online state is derived from durable session records and live PPP interfaces; session history is retained when Linux reuses a `pppN` interface name, and disconnect logic can fall back to active database sessions if an online marker is missing.
- The OpenVPN daemon runs as the dedicated unprivileged `multi-x-openvpn` identity with only `CAP_NET_ADMIN` in its capability set, and uses a separate database, not the panel/sales database. Its private server key is readable only by root and the dedicated OpenVPN group; the daemon does not perform an internal UID/GID drop. Its account engine includes per-account username/password authentication (salted PBKDF2 verifiers), expiry, traffic quota, and a configurable 1-128 concurrent-session limit. OpenVPN's `username-as-common-name` option is intentionally disabled because it imposes a 64-character username ceiling; the panel accepts up to 127 ASCII bytes for usernames and 127 UTF-8 bytes for passwords, matching the stock OpenVPN credential buffer. Session disconnects target each active remote IP:port through the management interface. OpenVPN connect/disconnect hooks reserve sessions, the status-v2 accounting worker samples traffic and disconnects disabled/expired/quota-exhausted users through the management socket, and the admin panel can download a shared client profile.
- The privileged root engine is isolated behind a Unix socket; the web and bot services run as the unprivileged `multix` user.
- Sales modules include customers, plans, orders, receipt storage, manual approval, ZarinPal request/verification, idempotent fulfillment claims, plan sale activation/pause controls, and a currency-separated collected-revenue summary. Manual receipt approval/rejection stores the reviewing admin, timestamp, and optional note in a durable review ledger; the pending receipt queue is reported separately. Receipt viewing is admin-only and confined to regular files inside the private receipt vault, with an explicit image media type. Rejection reasons are recorded from both the web panel and Telegram; Telegram rejection requires a configured manager ID. Verified payment timestamps are persisted, and the last 30 days of collections are grouped by UTC date, currency, and payment method. A gateway reconciliation report flags pending intents older than 15 minutes, paid gateway orders without a recorded event, and recorded events whose orders are not paid. An unverified browser failure redirect never marks an order failed; final state requires server-side provider verification. The admin panel exposes customer VPN status (online/offline, expiry, usage and active remote IPs) without returning password hashes. Telegram handlers include catalog, card/gateway selection, receipt submission, admin approval/rejection, order history, and `/myaccount` for a customer's own VPN status.
- `install.sh` is an initial interactive Ubuntu 22.04/24.04 amd64 installer. It configures L2TP/IPsec and OpenVPN (TCP/1194), creates a private OpenVPN CA/server certificate and TLS-crypt key, installs the client profile template, adds NAT/firewall rules, and refuses overlapping L2TP/OpenVPN subnets. CI now installs the real OpenVPN binary and parses both generated server and client profiles on Ubuntu 22.04/24.04. A clean-VPS install and real client connection/traffic test are still pending.
- After installation, run `sudo multi-x-l2tp-diagnose` to inspect IPsec/xl2tpd/OpenVPN services, UDP and TCP listeners, PPP hooks, forwarding, and firewall rules. The report never prints passwords, private keys, or the IPsec PSK.

This remains an incomplete development build, not a finished or production-ready panel. Do not deploy it for customers until clean-VPS installation, browser workflows, real L2TP/IPsec and OpenVPN connectivity, concurrent-session limits, quota accuracy, payment callbacks, and security testing have passed.

## Project goals and implementation order

1. **Core web panel:** login, dashboard, navigation, settings, audit log, and L2TP/sales screens are present; browser acceptance and some admin workflows remain.
2. **L2TP/IPsec engine:** account lifecycle code exists; live strongSwan/xl2tpd/pppd validation, username edge cases, and quota/expiry enforcement need integration testing.
3. **OpenVPN engine:** per-user password authentication, configurable concurrent-session caps, expiry, traffic quota, connect/disconnect hooks, status sampling, and management-interface disconnects are implemented; validate the real OpenVPN daemon and multiple clients on a clean VPS.
4. **Live state and accounting:** L2TP PPP hooks/sysfs sampling and OpenVPN status sampling exist; verify byte direction, reconnect handling, counter resets, quota enforcement, and disconnect behavior on real clients.
5. **Sales backend:** customers, plans, orders, receipts, and fulfillment code exist; advanced reports and full lifecycle testing remain.
6. **Telegram bot:** initial catalog, orders, payment choices, receipt intake, and admin review exist; full bot acceptance and renewal/status flows remain.
7. **Payments:** manual approval and ZarinPal verification foundations exist; race/idempotency and provider acceptance testing remain.
8. **Clean-server installer and operations:** initial installer and services exist; backups, rollback, firewall variants, and repeatable clean-VPS tests remain.
9. **WireGuard site-to-site tunnel:** an initial privileged-engine lifecycle and panel screen now exist; real two-server handshake, route policy, and clean-VPS validation remain.

Do not skip ahead to the tunnel while stages 1–8 are unfinished.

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

## WireGuard site-to-site tunnel (initial implementation)

The panel can create, inspect, and delete a WireGuard interface through the root-only engine. Private keys remain on the local server with mode 0600; only public keys are returned. It supports one peer per interface, ordinary explicit routes, and an IPv4 source-policy mode for routing an entire L2TP client subnet through the peer without changing the local server's main default route (not per-account selection). A reciprocal IPv4 exit-gateway mode can install isolated nftables forwarding/NAT rules for the selected client subnet; host-firewall integration, provider firewall opening, multi-peer management, and real two-server acceptance testing remain outstanding.

See the setup guides: [English](docs/WIREGUARD-SITE-TO-SITE.md) | [فارسی](docs/WIREGUARD-SITE-TO-SITE.fa.md).

- Customer-scoped order and renewal history is available in the admin panel and Telegram `/myorders`, without exposing private receipt paths or credential hashes.

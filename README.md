# MULTI-X

Standalone L2TP account management and sales platform.

## Goals

- Install on a **new, dedicated server** without modifying any existing VPN server or production panel.
- One-command installation for supported Ubuntu LTS servers.
- Black-and-gold responsive web admin with secure login.
- Provision and manage L2TP accounts: time-limited, unlimited-data, and quota-limited.
- Show online/offline sessions and usage, renew, disable, enable, and delete accounts.
- Telegram bot connected to the same backend for catalog, ordering, payment, delivery, renewals, and customer status.
- Admin-managed products, plans, pricing, orders, customers, and sales reports.
- Support both manual card-to-card payments (configurable recipient/card details, receipt upload, pending review, approval/rejection with audit trail) and online gateways (provider adapter, verified webhook, idempotent confirmation, automatic fulfillment).
- Secure API, password hashing, secret handling, audit log, backups, and service health checks.
- **WireGuard site-to-site traffic tunnel** between two independently administered servers. This is a traffic-routing feature, not a control-plane/node-management tunnel.

## Payment and fulfillment rules

- A receipt image or customer-submitted transaction reference is not proof of payment by itself. Card-to-card orders remain pending until an authorized administrator verifies and approves them.
- Online gateway orders are fulfilled only after server-side verification with the payment provider; never trust a browser redirect or client-supplied success flag.
- Both payment paths use one fulfillment pipeline to prevent duplicate account creation.
- Never store full card security codes or expose payment-provider secrets to the Telegram bot.

## WireGuard site-to-site tunnel

The tunnel connects two servers so selected VPN-client traffic can enter one server and exit through the other. The panel is intended to provide peer setup, key handling, allowed routes, endpoint/port settings, start/stop, connection health, and traffic counters.

- Use WireGuard with one keypair per peer and least-privilege AllowedIPs.
- Generate private keys on the host that owns them; never send a private key to the other peer or expose it in the browser, API responses, logs, or Telegram.
- Exchange only public keys and the minimum peer configuration required.
- Support explicit route selection; do not silently replace the server's default route.
- Enable forwarding and narrowly scoped firewall/NAT rules only after showing planned changes and obtaining administrator confirmation.
- Keep tunnel configuration separate from L2TP/IPsec and existing network services. Do not overwrite existing WireGuard files, interfaces, firewall rules, or routes.
- Provide preflight checks, configuration validation, handshake/peer status, byte counters, and rollback on failed activation.
- Tunnel removal must remove only resources created and owned by MULTI-X.
- Initial scope is two-server traffic tunneling. Central management/control-plane connectivity between panel and nodes is out of scope.

See [docs/WIREGUARD-SITE-TO-SITE.md](docs/WIREGUARD-SITE-TO-SITE.md) for intended behavior and safety requirements.

## Isolation and safety

MULTI-X is a new standalone deployment. The installer must refuse to overwrite an existing panel installation or reuse existing VPN service configuration by default. It must not connect to, alter, or restart services on another server. Install on a clean dedicated Ubuntu server and use a separate IP/hostname, database, credentials, ports, and systemd services.

## Planned installation

The release installer will validate the OS and resources, install required packages, configure the L2TP/IPsec stack, initialize the database, create the first administrator, configure the web service and optional Telegram bot, enable firewall rules, and print the final panel URL and setup details. It must stop on errors and preserve logs; it must never print secrets into public logs.

## Core modules

1. Admin authentication and dashboard.
2. L2TP/IPsec server and account lifecycle.
3. Session status and traffic accounting.
4. Products, plans, pricing, orders, payment methods, receipts, and gateway integrations.
5. Telegram bot integration.
6. Customer and reseller management (reseller module can be enabled separately).
7. WireGuard site-to-site tunnel management and traffic routing.
8. Backups, audit events, and system settings.

## Supported platform

Target: Ubuntu 22.04 LTS and 24.04 LTS, x86_64. Other distributions are not supported until tested.

## Development status

Project bootstrap/specification only. The WireGuard feature is **specified, not implemented or tested yet**. Do not use this repository's installer on a production server until implementation, security review, and clean-server installation tests are complete.

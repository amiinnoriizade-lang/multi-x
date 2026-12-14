# MULTI-X

Standalone L2TP account management and sales platform.

## Goals

- Install on a **new, dedicated server** without modifying any existing VPN server or production panel.
- One-command installation for supported Ubuntu LTS servers.
- Black-and-gold responsive web admin with secure login.
- Provision and manage L2TP accounts: time-limited, unlimited-data, and quota-limited.
- Show online/offline sessions and usage, renew, disable, enable, and delete accounts.
- Telegram bot connected to the same backend for catalog, ordering, payment, delivery, renewals, and customer status.
- Admin-managed products, prices, orders, customers, and sales reports.
- Support **both manual card-to-card payments** (admin-configurable recipient/card details, receipt upload, pending review, approve/reject with audit trail) and **online payment gateways** (provider adapter, payment initiation, verified callback/webhook, idempotent confirmation, and automatic order fulfillment).
- Allow the administrator to enable/disable payment methods and configure prices and payment instructions from the web panel.
- Secure API, password hashing, secret handling, audit log, backups, and service health checks.

## Payment and fulfillment rules

- A receipt image or customer-submitted transaction reference is not proof of payment by itself. Card-to-card orders remain pending until an authorized administrator verifies and approves them.
- Online gateway orders are fulfilled only after server-side verification with the payment provider; never trust a browser redirect or client-supplied success flag.
- Both payment paths create the same order/payment records and use one fulfillment pipeline to prevent duplicate account creation.
- Never store full card security codes or payment-provider secrets in plaintext or expose them to the Telegram bot.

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
7. Backups, audit events, and system settings.

## Supported platform

Target: Ubuntu 22.04 LTS and 24.04 LTS, x86_64. Other distributions are not supported until tested.

## Development status

Project bootstrap/specification only. Do not use this repository's installer on a production server until the implementation, security review, and clean-server installation tests are complete.

# WireGuard site-to-site tunnel

MULTI-X now has an initial, single-interface WireGuard lifecycle managed by the root-only privileged engine and exposed to authenticated administrators.

## Current behavior

- Creates an interface with an mx-prefixed name (for example mx51820).
- Generates the local private key with wg genkey; the private key is written only to /etc/multi-x/wireguard/<interface>.conf, mode 0600.
- Returns the local public key once so it can be entered on the remote server.
- Accepts the remote public key, endpoint, tunnel addresses and explicit remote LAN routes.
- Starts a dedicated systemd instance unit; a boot-time restore service brings saved tunnel configs back after reboot.
- Reports interface state, peer handshake timestamp and byte counters.
- Deletes the interface and its local configuration on administrator request.

## Create a site-to-site link

1. Install MULTI-X on both dedicated Ubuntu 22.04/24.04 amd64 servers.
2. On each server, decide a unique tunnel subnet and the LAN subnet behind it. Example: tunnel 10.77.0.0/30, server A 10.77.0.1/30, server B 10.77.0.2/30; LAN A 192.168.10.0/24, LAN B 192.168.50.0/24.
3. On server A, open تانل بین‌سروری in the panel. Set endpoint to the public address and UDP listen port of server B, paste B's public key, set local address 10.77.0.1/30, peer address 10.77.0.2/30, and AllowedIPs to 192.168.50.0/24. Create the tunnel and copy the displayed A public key.
4. On server B, create the reciprocal tunnel: endpoint A, public key A, local address 10.77.0.2/30, peer address 10.77.0.1/30, AllowedIPs 192.168.10.0/24.
5. Permit the chosen UDP listen port on both provider firewalls and any host firewall. The installer intentionally does not rewrite firewall policies for WireGuard.
6. Ensure IP forwarding and explicit forwarding policy allow only the desired LAN-to-LAN traffic. Do not add broad any-to-any forwarding rules.
7. Check the tunnel status in both panels. A nonzero latest handshake and increasing transfer counters indicate peer communication; they do not alone prove end-to-end LAN routing.

## Safety and limitations

- Default routes (0.0.0.0/0 and ::/0) are rejected. Only explicit routes are accepted; routes overlapping the tunnel transport subnet are rejected.
- The module currently creates one peer per interface. Multi-peer editing, peer rotation, route/firewall policy management, NAT, and automatic LAN forwarding are not implemented.
- Interface deletion disables its systemd unit, removes its config and stops the interface. Back up configuration securely before deleting.
- The installer loads the WireGuard kernel module and installs wireguard-tools; it does not automatically open provider firewall ports.
- Do not expose private keys in support logs or screenshots.
- CI tests validation and mocked lifecycle behavior. No real two-server handshake or clean-VPS integration test has been completed yet.

# WireGuard site-to-site tunnel

[English](WIREGUARD-SITE-TO-SITE.md) | [فارسی](WIREGUARD-SITE-TO-SITE.fa.md)

MULTI-X now has an initial, single-interface WireGuard lifecycle managed by the root-only privileged engine and exposed to authenticated administrators.

## Current behavior

- Creates an interface with an mx-prefixed name (for example mx51820).
- Supports two-phase key exchange: each server can prepare its public key before tunnel creation. The private key remains in a local mode-0600 pending file and is consumed into the protected interface config when the tunnel is created.
- Accepts the remote public key, endpoint, tunnel addresses and explicit remote LAN routes.
- Starts a dedicated systemd instance unit; a boot-time restore service brings saved tunnel configs back after reboot.
- Reports interface state separately from peer reachability: no handshake, recent handshake (within 180 seconds), or stale handshake; also reports endpoint, AllowedIPs, keepalive and RX/TX byte counters.
- Deletes the interface and its local configuration on administrator request.

## Two-sided key exchange and setup

1. On both servers, choose an interface name such as `mx51820` and click **Prepare this server's public key** before creating either tunnel.
2. Transfer only each server's public key to the other server. Never copy or send the private key. Repeating the prepare action reuses the same pending key.
3. On server A, enter B's public key, B's public endpoint, A's local tunnel address and B's tunnel address, then create the tunnel. Repeat on server B with A's public key and reversed tunnel addresses.
4. To discard an unused prepared key, delete the interface from the tunnel section; its pending key is removed too. A pending key is automatically removed after successful tunnel creation.

## Create a site-to-site link

1. Install MULTI-X on both dedicated Ubuntu 22.04/24.04 amd64 servers.
2. On each server, decide a unique tunnel subnet and the LAN subnet behind it. Example: tunnel 10.77.0.0/30, server A 10.77.0.1/30, server B 10.77.0.2/30; LAN A 192.168.10.0/24, LAN B 192.168.50.0/24.
3. On server A, open تانل بین‌سروری in the panel. Set endpoint to the public address and UDP listen port of server B, paste B's public key, set local address 10.77.0.1/30, peer address 10.77.0.2/30, and AllowedIPs to 192.168.50.0/24. Create the tunnel and copy the displayed A public key.
4. On server B, create the reciprocal tunnel: endpoint A, public key A, local address 10.77.0.2/30, peer address 10.77.0.1/30, AllowedIPs 192.168.10.0/24.
5. Permit the chosen UDP listen port on both provider firewalls and any host firewall. The installer intentionally does not rewrite firewall policies for WireGuard.
6. Ensure IP forwarding and explicit forwarding policy allow only the desired LAN-to-LAN traffic. Do not add broad any-to-any forwarding rules.
7. Check the tunnel status in both panels. A recent latest handshake (the panel labels handshakes up to 180 seconds old as recent) indicates peer communication. An interface marked up without a recent handshake is not a healthy tunnel. Increasing transfer counters show traffic exchange, but do not alone prove end-to-end LAN routing.

## Route an L2TP client subnet through the remote peer (IPv4)

The local tunnel form also has an explicit **عبور ترافیک زیرشبکه L2TP** mode. It requires the actual IPv4 PPP client subnet used by xl2tpd/pppd (for example `10.8.0.0/24`). It routes every client whose PPP address belongs to that subnet; it does not yet select individual accounts. In this mode:

- MULTI-X installs a dedicated routing table and a source-based `ip rule` for that subnet only.
- The WireGuard config uses `Table = off`; it does not replace the server's own main default route.
- The WireGuard peer AllowedIPs include `0.0.0.0/0` so selected client destinations can be encrypted. Other host traffic is not selected by this policy rule.
- On the receiving server, create the reciprocal WireGuard interface and select **این سرور خروجی اینترنت تونل باشد**. Leave the AllowedIPs field empty, enter the same client subnet and the real WAN interface name (for example `ens3`). Exit-gateway mode adds that exact subnet to the peer AllowedIPs, enables IPv4 forwarding while the tunnel is up, and installs isolated nftables forward/NAT rules scoped to that subnet and WAN interface.
- The exit gateway does not override other firewall chains. If an existing host firewall blocks forwarding, its policy must explicitly permit this traffic. The provider UDP port still needs to be opened separately.
- Exit-gateway mode currently supports IPv4 only. It leaves `net.ipv4.ip_forward=1` enabled after the tunnel is stopped rather than risking disabling forwarding used by another service; the value is re-applied whenever the tunnel starts.
- The default installer PPP pool is `192.168.42.10-192.168.42.250`, corresponding to `192.168.42.0/24`; verify the actual xl2tpd pool before using the prefilled subnet.

To return to ordinary site-to-site routing, delete the tunnel and recreate it in **شبکه به شبکه** mode. Do not manually add a default route to the host's main table.

## Safety and limitations

- User-supplied default routes (0.0.0.0/0 and ::/0) are rejected in ordinary site-to-site mode. Client-egress mode generates its own IPv4 0.0.0.0/0 AllowedIPs with `Table = off` and a source-only policy rule; it does not change the host's main default route. Routes overlapping the tunnel transport subnet are rejected.
- The module currently creates one peer per interface. Multi-peer editing, peer rotation, automatic host-firewall integration, and full two-server policy acceptance testing are not implemented. Selected-client source routing is IPv4-only and does not change the local server's main default route.
- Interface deletion disables its systemd unit, removes its config and stops the interface. Back up configuration securely before deleting.
- The installer loads the WireGuard kernel module and installs wireguard-tools; it does not automatically open provider firewall ports.
- Do not expose private keys in support logs or screenshots.
- CI tests validation, mocked lifecycle behavior, and handshake-state classification. No real two-server handshake or clean-VPS integration test has been completed yet.

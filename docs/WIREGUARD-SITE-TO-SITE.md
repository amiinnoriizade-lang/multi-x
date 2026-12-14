# WireGuard site-to-site traffic tunnel

## Status

Design specification only. No tunnel daemon, API endpoint, UI, installer, or live routing operation has been implemented or tested yet.

## User-visible model

MULTI-X manages a tunnel between exactly two hosts in the first release:

- **Exit/server A**: the server receiving selected VPN-client traffic.
- **Egress/server B**: the server that forwards that traffic to the internet or a configured destination network.

The administrator chooses the client subnet(s) or specific destination routes to send through the tunnel. All other traffic remains on its existing route unless the administrator explicitly selects a full-tunnel mode in a later, separately confirmed feature.

## Provisioning flow

1. Collect each peer's public endpoint, UDP listen port, tunnel address, and explicitly approved route list.
2. Run read-only preflight checks on both hosts: OS support, WireGuard availability, port conflicts, existing interface/config names, address overlap, route overlap, forwarding state, and firewall manager.
3. Generate each private/public keypair locally on its owning host. Private keys remain on that host and are written with restrictive file permissions.
4. Exchange public keys and render peer configurations. Never transfer private keys between hosts.
5. Show a change preview: interface name, tunnel addresses, peer endpoint, AllowedIPs, routes, forwarding changes, firewall/NAT rules, and affected services.
6. Require explicit administrator confirmation on both hosts before applying network changes.
7. Validate configuration before activation, bring up the dedicated interface, and verify a recent handshake and expected route behavior.
8. If activation or verification fails, restore only the exact routes, sysctls, and firewall rules created by this operation.

## Network and routing rules

- Use a dedicated interface name and dedicated configuration path owned by MULTI-X.
- Reject overlapping tunnel addresses, local networks, and AllowedIPs.
- Never replace the default route implicitly.
- Do not flush firewall tables or rewrite an existing firewall ruleset.
- Add narrowly scoped forwarding and NAT rules with unique comments/handles so they can be identified and removed safely.
- Detect whether nftables, iptables, UFW, or firewalld owns the active policy; refuse ambiguous or unsupported states instead of guessing.
- Preserve existing L2TP/IPsec interfaces, routes, services, and configuration.
- Apply persistent forwarding settings only after explicit approval and record the previous value for rollback.

## Panel/API behavior

The panel should expose create, inspect, start, stop, rotate-key, and delete operations. Each operation must be authenticated, authorized, CSRF-protected where applicable, rate-limited, and written to the audit log.

Private keys must never be returned by read APIs after initial generation. The UI may show a one-time local setup result only when unavoidable; prefer host-local provisioning so private key material never leaves its host. Logs and error messages must redact key material and credentials.

Tunnel status should distinguish configured, starting, connected (recent handshake), stale/no-handshake, stopped, and error. Display latest handshake age, transfer bytes, endpoint reachability, and last validation error. A successful process start alone must not be reported as a healthy tunnel.

## Safety and ownership

- Every managed resource must carry an ownership marker identifying the MULTI-X tunnel ID.
- Delete/rollback may remove only resources whose ownership can be verified.
- If a route, interface, firewall rule, or config file cannot be confidently attributed to MULTI-X, stop and require manual review.
- Never run destructive network commands such as firewall flushes or broad route deletion.
- Do not silently modify SSH reachability or the administrator's default route.
- Require an out-of-band recovery path before applying changes that could interrupt remote access.

## Acceptance tests before release

1. Establish a tunnel between two clean Ubuntu 22.04 hosts and between two clean Ubuntu 24.04 hosts.
2. Verify selected client-subnet traffic exits through server B and unrelated traffic keeps its original route.
3. Verify online status requires a recent WireGuard handshake, and byte counters change under traffic.
4. Restart both hosts and verify only MULTI-X-owned tunnel configuration returns.
5. Test wrong keys, unreachable endpoint, UDP port conflict, overlapping subnets, missing kernel support, and firewall-manager ambiguity.
6. Force failure during activation and prove rollback preserves pre-existing routes, firewall rules, L2TP/IPsec, and SSH access.
7. Delete the tunnel and prove no unrelated interface, route, firewall rule, or service is changed.
8. Review logs, API responses, backups, and database records to ensure private keys are not exposed.

Do not advertise this feature as production-ready until all acceptance tests pass on real two-host infrastructure.
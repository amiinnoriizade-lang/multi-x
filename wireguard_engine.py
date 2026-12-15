"""Safe, side-effect-free WireGuard site-to-site configuration primitives.

Actual interface and route changes are deliberately handled by the privileged
engine only after the panel has shown an explicit change preview.
"""
import base64
import ipaddress
import re


class WireGuardError(ValueError):
    pass


def validate_interface_name(value):
    value = str(value or "")
    if not re.fullmatch(r"mx[0-9]{1,5}", value):
        raise WireGuardError("Interface name must use the MULTI-X mxNNNNN format")
    return value


def validate_endpoint(value):
    value = str(value or "").strip()
    if not value or len(value) > 253:
        raise WireGuardError("A valid peer endpoint is required")
    host = value
    port_text = ""
    if value.startswith("["):
        match = re.fullmatch(r"\[([^]]+)\]:([0-9]{1,5})", value)
        if not match:
            raise WireGuardError("IPv6 endpoints must use [address]:port format")
        host, port_text = match.groups()
        try:
            if ipaddress.ip_address(host).version != 6:
                raise ValueError
        except ValueError:
            raise WireGuardError("Invalid IPv6 endpoint") from None
    else:
        if value.count(":") != 1:
            raise WireGuardError("Endpoint must be hostname:port or [IPv6]:port")
        host, port_text = value.rsplit(":", 1)
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*", host):
                raise WireGuardError("Invalid peer hostname or IP address") from None
    try:
        port = int(port_text)
    except ValueError:
        raise WireGuardError("Endpoint port must be between 1 and 65535") from None
    if not 1 <= port <= 65535:
        raise WireGuardError("Endpoint port must be between 1 and 65535")
    return value


def validate_public_key(value):
    try:
        raw = base64.b64decode(str(value or ""), validate=True)
    except (ValueError, TypeError):
        raise WireGuardError("Peer public key is not valid WireGuard key material") from None
    if len(raw) != 32:
        raise WireGuardError("Peer public key must decode to exactly 32 bytes")
    return base64.b64encode(raw).decode("ascii")


def validate_networks(values, address_family):
    if not isinstance(values, (list, tuple)) or not values:
        raise WireGuardError("At least one explicit peer route is required")
    networks = []
    for value in values:
        try:
            network = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError:
            raise WireGuardError("Invalid AllowedIPs network") from None
        if network.prefixlen == 0:
            raise WireGuardError("Default routes are disabled; choose explicit subnets")
        if network.version != address_family:
            raise WireGuardError("Peer routes must match the tunnel address family")
        if any(network.overlaps(existing) for existing in networks):
            raise WireGuardError("Peer routes overlap; provide non-overlapping networks")
        networks.append(network)
    return [str(network) for network in networks]


def validate_tunnel(data):
    if not isinstance(data, dict):
        raise WireGuardError("Tunnel configuration must be an object")
    interface = validate_interface_name(data.get("interface"))
    endpoint = validate_endpoint(data.get("peer_endpoint"))
    public_key = validate_public_key(data.get("peer_public_key"))
    try:
        local = ipaddress.ip_interface(str(data.get("local_address", "")))
        peer = ipaddress.ip_interface(str(data.get("peer_address", "")))
    except ValueError:
        raise WireGuardError("Both tunnel addresses must be valid CIDR interface addresses") from None
    if local.version != peer.version or local.ip == peer.ip:
        raise WireGuardError("Local and peer tunnel addresses must be distinct and use the same IP family")
    if local.network != peer.network:
        raise WireGuardError("Local and peer tunnel addresses must belong to the same tunnel subnet")
    traffic_mode = str(data.get("traffic_mode", "site_to_site"))
    if traffic_mode not in ("site_to_site", "client_egress", "exit_gateway"):
        raise WireGuardError("Unsupported traffic mode")
    if traffic_mode == "exit_gateway":
        if data.get("allowed_ips"):
            raise WireGuardError("Exit-gateway routes are derived from the client subnet; leave AllowedIPs empty")
        routes = []
    else:
        routes = validate_networks(data.get("allowed_ips"), local.version)
    if any(ipaddress.ip_network(route).overlaps(local.network) for route in routes):
        raise WireGuardError("Peer routes must not overlap the tunnel transport subnet")
    listen_port = data.get("listen_port", 51820)
    if isinstance(listen_port, bool) or not isinstance(listen_port, int) or not 1 <= listen_port <= 65535:
        raise WireGuardError("Listen port must be between 1 and 65535")
    keepalive = data.get("persistent_keepalive", 25)
    if isinstance(keepalive, bool) or not isinstance(keepalive, int) or not 0 <= keepalive <= 65535:
        raise WireGuardError("Persistent keepalive must be between 0 and 65535 seconds")
    source_subnet = None
    route_table = None
    route_priority = None
    wan_interface = None
    if traffic_mode in ("client_egress", "exit_gateway"):
        if local.version != 4:
            raise WireGuardError("Selected-client routing currently supports IPv4 only")
        try:
            source = ipaddress.ip_network(str(data.get("source_subnet", "")), strict=False)
        except ValueError:
            raise WireGuardError("A valid IPv4 client source subnet is required") from None
        if source.version != 4 or source.prefixlen == 0:
            raise WireGuardError("Client source subnet must be an explicit IPv4 subnet")
        if source.overlaps(local.network):
            raise WireGuardError("Client source subnet must not overlap the tunnel subnet")
        source_subnet = str(source)
        if traffic_mode == "client_egress":
            suffix = int(interface[2:])
            route_table = 200000 + suffix
            route_priority = 200000 + suffix
        else:
            wan_interface = str(data.get("wan_interface", "")).strip()
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", wan_interface):
                raise WireGuardError("A valid WAN interface name is required for exit-gateway mode")
            if wan_interface == interface:
                raise WireGuardError("WAN interface must differ from the WireGuard interface")
    return {
        "interface": interface,
        "peer_endpoint": endpoint,
        "peer_public_key": public_key,
        "local_address": str(local),
        "peer_address": str(peer),
        "peer_ip": str(peer.ip),
        "allowed_ips": routes,
        "listen_port": listen_port,
        "persistent_keepalive": keepalive,
        "traffic_mode": traffic_mode,
        "source_subnet": source_subnet,
        "route_table": route_table,
        "route_priority": route_priority,
        "wan_interface": wan_interface,
    }


def render_config(data, private_key):
    """Render a local peer config; caller must store it with mode 0600."""
    config = validate_tunnel(data)
    private_key = str(private_key or "").strip()
    try:
        raw = base64.b64decode(private_key, validate=True)
    except (ValueError, TypeError):
        raise WireGuardError("Local private key is invalid") from None
    if len(raw) != 32:
        raise WireGuardError("Local private key must decode to exactly 32 bytes")
    allowed_routes = list(config["allowed_ips"])
    if config["traffic_mode"] == "client_egress":
        allowed_routes.append("0.0.0.0/0")
    elif config["traffic_mode"] == "exit_gateway":
        allowed_routes = [config["source_subnet"]]
    allowed = ", ".join(allowed_routes + [config["peer_ip"] + ("/128" if ":" in config["peer_ip"] else "/32")])
    lines = [
        "[Interface]",
        f"Address = {config['local_address']}",
        f"ListenPort = {config['listen_port']}",
        f"PrivateKey = {private_key}",
    ]
    if config["traffic_mode"] == "client_egress":
        table = config["route_table"]
        priority = config["route_priority"]
        source = config["source_subnet"]
        lines.extend([
            "Table = off",
            f"PostUp = ip route replace default dev %i table {table}",
            f"PostUp = ip rule del from {source} table {table} priority {priority} 2>/dev/null || true",
            f"PostUp = ip rule add from {source} table {table} priority {priority}",
            f"PostDown = ip rule del from {source} table {table} priority {priority} 2>/dev/null || true",
            f"PostDown = ip route del default dev %i table {table} 2>/dev/null || true",
        ])
    elif config["traffic_mode"] == "exit_gateway":
        interface = config["interface"]
        lines.extend([
            "PostUp = sysctl -w net.ipv4.ip_forward=1",
            f"PostUp = nft -f /etc/multi-x/wireguard/{interface}.nft",
            f"PostDown = nft delete table inet {interface} 2>/dev/null || true; nft delete table ip {interface}_nat 2>/dev/null || true",
        ])
    lines.extend([
        "",
        "[Peer]",
        f"PublicKey = {config['peer_public_key']}",
        f"Endpoint = {config['peer_endpoint']}",
        f"AllowedIPs = {allowed}",
        f"PersistentKeepalive = {config['persistent_keepalive']}",
        "",
    ])
    return "\n".join(lines)


def render_nft_policy(data):
    """Render isolated, narrowly-scoped IPv4 forwarding and NAT rules."""
    config = validate_tunnel(data)
    if config["traffic_mode"] != "exit_gateway":
        raise WireGuardError("NFT policy is only available in exit-gateway mode")
    interface = config["interface"]
    wan = config["wan_interface"]
    source = config["source_subnet"]
    return "\n".join([
        f"add table inet {interface}",
        f"add chain inet {interface} forward {{ type filter hook forward priority filter; policy accept; }}",
        f'add rule inet {interface} forward iifname "{interface}" oifname "{wan}" ip saddr {source} accept',
        f'add rule inet {interface} forward iifname "{wan}" oifname "{interface}" ip daddr {source} ct state established,related accept',
        f"add table ip {interface}_nat",
        f"add chain ip {interface}_nat postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}",
        f'add rule ip {interface}_nat postrouting ip saddr {source} oifname "{wan}" masquerade',
        "",
    ])

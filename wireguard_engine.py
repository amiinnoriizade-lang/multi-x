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
    routes = validate_networks(data.get("allowed_ips"), local.version)
    if any(ipaddress.ip_network(route).overlaps(local.network) for route in routes):
        raise WireGuardError("Peer routes must not overlap the tunnel transport subnet")
    listen_port = data.get("listen_port", 51820)
    if isinstance(listen_port, bool) or not isinstance(listen_port, int) or not 1 <= listen_port <= 65535:
        raise WireGuardError("Listen port must be between 1 and 65535")
    keepalive = data.get("persistent_keepalive", 25)
    if isinstance(keepalive, bool) or not isinstance(keepalive, int) or not 0 <= keepalive <= 65535:
        raise WireGuardError("Persistent keepalive must be between 0 and 65535 seconds")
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
    allowed = ", ".join(config["allowed_ips"] + [config["peer_ip"] + ("/128" if ":" in config["peer_ip"] else "/32")])
    return (
        "[Interface]\n"
        f"Address = {config['local_address']}\n"
        f"ListenPort = {config['listen_port']}\n"
        f"PrivateKey = {private_key}\n\n"
        "[Peer]\n"
        f"PublicKey = {config['peer_public_key']}\n"
        f"Endpoint = {config['peer_endpoint']}\n"
        f"AllowedIPs = {allowed}\n"
        f"PersistentKeepalive = {config['persistent_keepalive']}\n"
    )

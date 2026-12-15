"""Root-only WireGuard interface lifecycle.

This module never invokes a shell. Private keys and configs stay on the local
host with restrictive permissions. Exit-gateway mode installs an isolated,
source-subnet-scoped nftables policy from a validated generated file.
"""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import wireguard_engine as config_engine


class WireGuardRuntimeError(RuntimeError):
    pass


def _run(args, *, input_text=None, check=True):
    try:
        result = subprocess.run(
            args, input=input_text, text=True, capture_output=True,
            timeout=30, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WireGuardRuntimeError(f"Could not execute {args[0]}: {exc}") from None
    if check and result.returncode:
        message = (result.stderr or result.stdout or "command failed").strip()
        raise WireGuardRuntimeError(message[:300])
    return result


def _require_tools(extra=()):
    missing = [name for name in ("wg", "wg-quick", "ip", "systemctl", *extra) if not shutil.which(name)]
    if missing:
        raise WireGuardRuntimeError("Missing WireGuard tools: " + ", ".join(missing))


def _interface_exists(name):
    result = _run(["ip", "link", "show", "dev", name], check=False)
    return result.returncode == 0


def prepare_tunnel_key(interface, config_dir="/etc/multi-x/wireguard"):
    """Create or reuse a local private key and return only its public key."""
    name = config_engine.validate_interface_name(interface)
    _require_tools()
    directory = Path(config_dir)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    key_path = directory / f".{name}.pending.key"
    if key_path.is_symlink():
        raise WireGuardRuntimeError("Refusing to use a symbolic-link pending key")
    if key_path.exists():
        if not key_path.is_file():
            raise WireGuardRuntimeError("Pending key path is not a regular file")
        private_key = key_path.read_text(encoding="ascii").strip()
        os.chmod(key_path, 0o600)
    else:
        private_key = _run(["wg", "genkey"]).stdout.strip()
        if not private_key:
            raise WireGuardRuntimeError("WireGuard returned an empty private key")
        fd, temporary = tempfile.mkstemp(prefix=".multix-key-", dir=str(directory), text=True)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write(private_key + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, key_path)
            os.chmod(key_path, 0o600)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
    public_key = _run(["wg", "pubkey"], input_text=private_key + "\n").stdout.strip()
    if not public_key:
        raise WireGuardRuntimeError("Could not derive the WireGuard public key")
    return {"interface": name, "public_key": public_key, "key_ready": True}


def create_tunnel(data, config_dir="/etc/multi-x/wireguard"):
    config = config_engine.validate_tunnel(data)
    _require_tools(("nft", "sysctl") if config["traffic_mode"] == "exit_gateway" else ())
    directory = Path(config_dir)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    path = directory / f"{config['interface']}.conf"
    nft_path = directory / f"{config['interface']}.nft"
    if path.exists() or nft_path.exists() or _interface_exists(config["interface"]):
        raise WireGuardRuntimeError("Tunnel interface or configuration already exists")
    pending_key = directory / f".{config['interface']}.pending.key"
    if pending_key.is_symlink():
        raise WireGuardRuntimeError("Refusing to use a symbolic-link pending key")
    private_key = pending_key.read_text(encoding="ascii").strip() if pending_key.exists() else _run(["wg", "genkey"]).stdout.strip()
    public_key = _run(["wg", "pubkey"], input_text=private_key + "\n").stdout.strip()
    rendered = config_engine.render_config(config, private_key)
    fd, temporary = tempfile.mkstemp(prefix=".multix-wg-", dir=str(directory), text=True)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(rendered)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
        if config["traffic_mode"] == "exit_gateway":
            nft_temporary = None
            try:
                nft_fd, nft_temporary = tempfile.mkstemp(prefix=".multix-nft-", dir=str(directory), text=True)
                os.fchmod(nft_fd, 0o600)
                with os.fdopen(nft_fd, "w", encoding="utf-8") as nft_stream:
                    nft_stream.write(config_engine.render_nft_policy(config))
                    nft_stream.flush()
                    os.fsync(nft_stream.fileno())
                os.replace(nft_temporary, nft_path)
                nft_temporary = None
                os.chmod(nft_path, 0o600)
            except Exception:
                path.unlink(missing_ok=True)
                nft_path.unlink(missing_ok=True)
                raise
            finally:
                if nft_temporary:
                    try:
                        os.unlink(nft_temporary)
                    except FileNotFoundError:
                        pass
        try:
            _run(["systemctl", "start", "multi-x-wireguard@" + config["interface"] + ".service"])
        except Exception:
            # systemd may have started the link before reporting a later failure.
            try:
                _run(["systemctl", "stop", "multi-x-wireguard@" + config["interface"] + ".service"], check=False)
                _run(["wg-quick", "down", str(path)], check=False)
            except Exception:
                pass
            path.unlink(missing_ok=True)
            nft_path.unlink(missing_ok=True)
            raise
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    pending_key.unlink(missing_ok=True)
    return {
        "interface": config["interface"],
        "public_key": public_key,
        "config_path": str(path),
        "status": "up",
        "listen_port": config["listen_port"],
    }


def tunnel_status(interface):
    """Report interface state separately from actual peer reachability."""
    import time

    name = config_engine.validate_interface_name(interface)
    _require_tools()
    if not _interface_exists(name):
        return {
            "interface": name, "status": "down",
            "peer_state": "interface_down", "peers": [],
        }
    result = _run(["wg", "show", name, "dump"])
    rows = result.stdout.strip().splitlines()
    now = int(time.time())
    peers = []
    for row in rows[1:]:
        fields = row.split("\t")
        if len(fields) >= 8:
            handshake = int(fields[4] or 0)
            age = max(0, now - handshake) if handshake else None
            if not handshake:
                state = "never"
            elif age <= 180:
                state = "recent"
            else:
                state = "stale"
            peers.append({
                "public_key": fields[0],
                "endpoint": fields[2] or None,
                "allowed_ips": fields[3].split(",") if fields[3] else [],
                "latest_handshake": handshake,
                "handshake_age_seconds": age,
                "handshake_state": state,
                "rx_bytes": int(fields[5] or 0),
                "tx_bytes": int(fields[6] or 0),
                "keepalive_seconds": int(fields[7] or 0),
            })
    if not peers:
        peer_state = "no_peer"
    elif any(peer["handshake_state"] == "recent" for peer in peers):
        peer_state = "connected"
    elif any(peer["handshake_state"] == "stale" for peer in peers):
        peer_state = "stale"
    else:
        peer_state = "waiting_for_handshake"
    return {
        "interface": name, "status": "up",
        "peer_state": peer_state, "peers": peers,
    }


def delete_tunnel(interface, config_dir="/etc/multi-x/wireguard"):
    name = config_engine.validate_interface_name(interface)
    _require_tools()
    path = Path(config_dir) / f"{name}.conf"
    nft_path = Path(config_dir) / f"{name}.nft"
    pending_key = Path(config_dir) / f".{name}.pending.key"
    if pending_key.is_symlink():
        raise WireGuardRuntimeError("Refusing to remove a symbolic-link pending key")
    _run(["systemctl", "stop", "multi-x-wireguard@" + name + ".service"], check=False)
    if _interface_exists(name):
        _run(["wg-quick", "down", str(path)])
    if nft_path.exists():
        for family, table in (("inet", name), ("ip", name + "_nat")):
            try:
                _run(["nft", "delete", "table", family, table], check=False)
            except WireGuardRuntimeError:
                # The nft binary may have been removed after tunnel creation.
                pass
    path.unlink(missing_ok=True)
    nft_path.unlink(missing_ok=True)
    pending_key.unlink(missing_ok=True)
    return {"interface": name, "status": "deleted"}

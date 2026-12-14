import json
import os
import socket


def request(action, **payload):
    path = os.environ.get("MULTIX_ENGINE_SOCKET", "/run/multi-x/engine.sock")
    message = json.dumps({"action": action, **payload}, separators=(",", ":")).encode() + b"\n"
    if len(message) > 8192:
        raise RuntimeError("Engine request is too large")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(15)
        sock.connect(path)
        sock.sendall(message)
        chunks = []
        total = 0
        while total <= 65536:
            part = sock.recv(4096)
            if not part:
                break
            chunks.append(part)
            total += len(part)
            if b"\n" in part:
                break
    raw = b"".join(chunks).split(b"\n", 1)[0]
    if not raw:
        raise RuntimeError("Privileged engine returned an empty response")
    result = json.loads(raw.decode("utf-8"))
    if not result.get("ok"):
        raise RuntimeError(result.get("error", "Privileged engine request failed"))
    return result.get("data", {})

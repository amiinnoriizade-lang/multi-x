"""Start all persisted MULTI-X WireGuard interfaces during boot."""
import subprocess
from pathlib import Path

import wireguard_engine

CONFIG_DIR = Path("/etc/multi-x/wireguard")


def main():
    failures = []
    for path in sorted(CONFIG_DIR.glob("mx*.conf")):
        try:
            name = wireguard_engine.validate_interface_name(path.stem)
            active = subprocess.run(
                ["ip", "link", "show", "dev", name],
                text=True, capture_output=True, timeout=15, check=False,
            )
            if active.returncode == 0:
                continue
            result = subprocess.run(
                ["wg-quick", "up", str(path)],
                text=True, capture_output=True, timeout=60, check=False,
            )
            if result.returncode:
                failures.append(f"{name}: {(result.stderr or result.stdout).strip()[:200]}")
        except Exception as exc:
            failures.append(f"{path.name}: {str(exc)[:200]}")
    if failures:
        raise SystemExit("WireGuard boot errors: " + "; ".join(failures))


if __name__ == "__main__":
    main()

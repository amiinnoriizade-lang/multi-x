#!/usr/bin/env python3
import os
import sys
import time
from pathlib import Path

import l2tp_engine

DB = os.environ.get("MULTIX_DB", "/var/lib/multi-x/multix.sqlite3")
CHAP = os.environ.get("MULTIX_CHAP_SECRETS", "/etc/ppp/chap-secrets")
ONLINE = os.environ.get("MULTIX_ONLINE_DIR", "/run/l2tp-online")
SECRET = os.environ.get("MULTIX_SESSION_SECRET", "")
SYSFS = os.environ.get("MULTIX_SYSFS_NET", "/sys/class/net")


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"up", "down", "poll"}:
        raise SystemExit("usage: accounting.py {up|down|poll}")
    action = sys.argv[1]
    l2tp_engine.init_schema(DB)
    if action == "up":
        l2tp_engine.session_up(DB, ONLINE, os.environ.get("PEERNAME", ""),
            os.environ.get("PPP_IFACE", ""), os.environ.get("PPP_REMOTE", ""))
    elif action == "down":
        l2tp_engine.session_down(DB, ONLINE, os.environ.get("PPP_IFACE", ""))
    else:
        if len(SECRET) < 32:
            raise SystemExit("MULTIX_SESSION_SECRET is missing or too short")
        while True:
            l2tp_engine.poll_accounting(DB, CHAP, ONLINE, SECRET)
            time.sleep(max(5, int(os.environ.get("MULTIX_ACCOUNTING_INTERVAL", "10"))))


if __name__ == "__main__":
    main()

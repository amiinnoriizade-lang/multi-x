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
    if action == "up":
        # Validate hook identity before touching the database. If schema setup
        # itself fails, do not leave an authenticated PPP link unaccounted.
        username = os.environ.get("PEERNAME", "")
        iface = os.environ.get("PPP_IFACE") or os.environ.get("IFNAME", "")
        remote_ip = os.environ.get("PPP_REMOTE") or os.environ.get("IPREMOTE", "")
        if not iface:
            raise SystemExit("PPP up hook is missing interface name")
        if not username:
            l2tp_engine._terminate_pppd_iface(iface)
            raise SystemExit("PPP up hook is missing authenticated peer name")
        try:
            pppd_pid = os.environ.get("MULTIX_PPPD_PID")
            l2tp_engine.init_schema(DB)
            l2tp_engine.session_up(DB, ONLINE, username, iface, remote_ip, pppd_pid=pppd_pid)
        except Exception:
            l2tp_engine._terminate_pppd_iface(iface)
            raise
    elif action == "down":
        iface = os.environ.get("PPP_IFACE") or os.environ.get("IFNAME", "")
        if not iface:
            raise SystemExit("PPP down hook is missing interface name")
        username = os.environ.get("PEERNAME") or None
        pppd_pid = os.environ.get("MULTIX_PPPD_PID")
        l2tp_engine.init_schema(DB)
        l2tp_engine.session_down(DB, ONLINE, iface, username=username, pppd_pid=pppd_pid)
    else:
        if len(SECRET) < 32:
            raise SystemExit("MULTIX_SESSION_SECRET is missing or too short")
        l2tp_engine.init_schema(DB)
        while True:
            l2tp_engine.poll_accounting(DB, CHAP, ONLINE, SECRET)
            time.sleep(max(1, int(os.environ.get("MULTIX_ACCOUNTING_INTERVAL", "2"))))

if __name__ == "__main__":
    main()

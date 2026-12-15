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
PPP_PID_DIR = os.environ.get("MULTIX_PPP_PID_DIR", "/run")
PROC_DIR = os.environ.get("MULTIX_PROC_DIR", "/proc")


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"up", "down", "poll"}:
        raise SystemExit("usage: accounting.py {up|down|poll}")
    action = sys.argv[1]
    if action == "up":
        username = os.environ.get("PEERNAME", "")
        iface = os.environ.get("PPP_IFACE") or os.environ.get("IFNAME", "")
        remote_ip = os.environ.get("PPP_REMOTE") or os.environ.get("IPREMOTE", "")
        if not iface:
            raise SystemExit("PPP up hook is missing interface name")
        hook_pid = os.environ.get("PPPD_PID")
        if not username:
            l2tp_engine._terminate_pppd_iface(iface, PPP_PID_DIR, PROC_DIR, hook_pid)
            raise SystemExit("PPP up hook is missing authenticated peer name")
        # The documented pppd hook environment does not include a PID. Resolve the
        # owning process from pppN.pid and verify it against /proc; accept an
        # explicit PPPD_PID only when a custom wrapper supplies one.
        pppd_pid = l2tp_engine._pppd_pid_for_iface(
            iface, PPP_PID_DIR, PROC_DIR, hook_pid
        )
        if pppd_pid is None:
            l2tp_engine._terminate_pppd_iface(iface, PPP_PID_DIR, PROC_DIR, hook_pid)
            raise SystemExit("PPP up hook cannot verify the owning pppd process")
        try:
            l2tp_engine.init_schema(DB)
        except Exception:
            l2tp_engine._terminate_pppd_iface(
                iface, PPP_PID_DIR, PROC_DIR, pppd_pid
            )
            raise
        # session_up owns its own fail-closed cleanup after schema setup.
        l2tp_engine.session_up(
            DB, ONLINE, username, iface, remote_ip, pppd_pid=pppd_pid
        )
    elif action == "down":
        iface = os.environ.get("PPP_IFACE") or os.environ.get("IFNAME", "")
        if not iface:
            raise SystemExit("PPP down hook is missing interface name")
        username = os.environ.get("PEERNAME") or None
        # The down hook runs before pppd exits; its PID file should still exist.
        # Never use the wrapper's PPID, which may identify run-parts.
        pppd_pid = l2tp_engine._pppd_pid_for_iface(iface, PPP_PID_DIR, PROC_DIR, os.environ.get("PPPD_PID"))
        if pppd_pid is None:
            # Do not let an unverifiable delayed hook close a possibly reused
            # pppN session. The accounting poller will close it after sysfs
            # confirms that the interface has disappeared.
            print("PPP down hook cannot verify pppd PID; deferring cleanup", file=sys.stderr)
            return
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

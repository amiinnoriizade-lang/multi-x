#!/usr/bin/env bash
set -euo pipefail

engine=systemd/multi-x-engine.service
accounting=systemd/multi-x-accounting.service
tmpfiles=systemd/multi-x.conf
wireguard=systemd/multi-x-wireguard@.service
wireguard_boot=systemd/multi-x-wireguard-boot.service
openvpn=systemd/multi-x-openvpn.service
openvpn_accounting=systemd/multi-x-openvpn-accounting.service
web=systemd/multi-x-web.service

grep -Fxq 'RuntimeDirectory=multi-x' "$engine"
grep -Fxq 'RuntimeDirectoryMode=0750' "$engine"
grep -Fxq 'After=network.target systemd-modules-load.service' "$engine"
grep -Eq '^ReadWritePaths=.* /etc/multi-x/wireguard /run/multi-x' "$engine"
grep -Fq 'wireguard-tools' install.sh
grep -Fq 'nftables' install.sh
grep -Fq '/etc/modules-load.d/multi-x-wireguard.conf' install.sh
grep -Fq "wireguard\\ntun" install.sh
grep -Fq 'systemd/multi-x-wireguard@.service /etc/systemd/system/multi-x-wireguard@.service' install.sh
grep -Fq 'ExecStart=/usr/bin/wg-quick up /etc/multi-x/wireguard/%i.conf' "$wireguard"
grep -Fq 'systemd/multi-x-wireguard-boot.service /etc/systemd/system/multi-x-wireguard-boot.service' install.sh
grep -Fq 'multi-x-wireguard-boot' install.sh
grep -Fq 'ExecStart=/usr/bin/python3 /opt/multi-x/wireguard_boot.py' "$wireguard_boot"
grep -Fxq 'd /run/l2tp-online 0750 root multix - -' "$tmpfiles"
grep -Eq '^ReadWritePaths=.* /run/multi-x /run/l2tp-online$' "$engine"
grep -Eq '^After=.*multi-x-engine.service$' "$accounting"
grep -Fxq 'Requires=multi-x-engine.service' "$accounting"
grep -Eq '^ReadWritePaths=.* /run/l2tp-online$' "$accounting"

grep -Fxq 'ExecStartPre=/opt/multi-x/.venv/bin/python /opt/multi-x/openvpn_engine.py recover' "$openvpn"
grep -Fxq 'ExecStartPre=/usr/bin/rm -f /run/multi-x-openvpn/status.log /run/multi-x-openvpn/mgmt.sock' "$openvpn"
grep -Fxq 'ExecStart=/usr/sbin/openvpn --config /etc/multi-x/openvpn/server.conf' "$openvpn"
grep -Fxq 'User=multi-x-openvpn' "$openvpn"
grep -Fxq 'Group=multix-openvpn' "$openvpn"
grep -Fxq 'SupplementaryGroups=multix-openvpn-key' "$openvpn"
grep -Fxq 'UMask=0007' "$openvpn"
grep -Fq 'MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3' "$openvpn"
grep -Fq 'MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3' "$openvpn_accounting"
grep -Fxq 'ReadWritePaths=/var/lib/multi-x-openvpn /run/multi-x-openvpn' "$openvpn"
grep -Fxq 'ReadWritePaths=/var/lib/multi-x-openvpn /run/multi-x-openvpn' "$openvpn_accounting"
grep -Eq '^ReadWritePaths=.* /var/lib/multi-x-openvpn /run/multi-x$' "$web"
! grep -Fq 'EnvironmentFile=/etc/multi-x/multi-x.env' "$openvpn"
! grep -Fq 'EnvironmentFile=/etc/multi-x/multi-x.env' "$openvpn_accounting"
grep -Fxq 'ProtectKernelModules=true' "$openvpn"
grep -Fxq 'CapabilityBoundingSet=CAP_NET_ADMIN' "$openvpn"
grep -Fxq 'AmbientCapabilities=CAP_NET_ADMIN' "$openvpn"
! grep -Fq 'CAP_SETPCAP' "$openvpn"
! grep -Fq 'CAP_DAC_OVERRIDE' "$openvpn"
grep -Eq '^After=.*multi-x-openvpn.service' "$openvpn_accounting"
grep -Fxq 'Requires=multi-x-openvpn.service multi-x-engine.service' "$openvpn_accounting"
grep -Fq 'openvpn_engine.py poll' "$openvpn_accounting"
grep -Fxq 'd /run/multi-x-openvpn 0700 multi-x-openvpn multix-openvpn - -' "$tmpfiles"
! grep -Fxq 'user multi-x-openvpn' install.sh
! grep -Fxq 'group multix-openvpn' install.sh
grep -Fq 'getent group multix-openvpn-key' install.sh
grep -Fq 'usermod -a -G multix-openvpn-key multi-x-openvpn' install.sh
grep -Fq 'chown root:multix-openvpn-key "$OPENVPN_DIR/server.key"' install.sh
grep -Fq 'chmod 0640 "$OPENVPN_DIR/server.key"' install.sh
key_group_line=$(grep -nF 'chown root:multix-openvpn-key "$OPENVPN_DIR/server.key"' install.sh | tail -n1 | cut -d: -f1)
bulk_group_line=$(grep -nF 'chown root:multix-openvpn "$OPENVPN_DIR" "$OPENVPN_DIR"/*' install.sh | cut -d: -f1)
[[ "$key_group_line" -gt "$bulk_group_line" ]]
grep -Fq 'proto tcp4-server' install.sh
grep -Fq 'proto tcp4-client' install.sh
grep -Fq '"-p tcp --dport 1194 -m comment --comment MULTI-X -j ACCEPT"' install.sh
! grep -Fq 'proto udp4' install.sh
! grep -Fq 'explicit-exit-notify 1' install.sh
grep -Fq 'install -d -o root -g multix-openvpn -m 2770 /var/lib/multi-x-openvpn' install.sh
grep -Fq 'runuser -u multix -- env MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3' install.sh
grep -Fq 'systemd/multi-x-openvpn.service /etc/systemd/system/multi-x-openvpn.service' install.sh
grep -Fq 'systemd/multi-x-openvpn-accounting.service /etc/systemd/system/multi-x-openvpn-accounting.service' install.sh

grep -Fq 'install -m 0644 "$APP_DIR/systemd/multi-x.conf" /etc/tmpfiles.d/multi-x.conf' install.sh
grep -Fq 'systemd-tmpfiles --create /etc/tmpfiles.d/multi-x.conf' install.sh
echo "MULTI-X runtime directory and service ordering checks passed"

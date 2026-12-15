#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INSTALLER="$ROOT/install.sh"

grep -Fq 'check_l2tp_subnet_is_free' "$INSTALLER"
grep -Fq 'openvpn-server@server' "$INSTALLER"
grep -Fq 'modprobe tun' "$INSTALLER"
grep -Fq '/dev/net/tun' "$INSTALLER"
grep -Fq '10.8.0.0/24' "$INSTALLER"
grep -Fq 'openvpn wireguard-tools' "$INSTALLER"
grep -Fq 'for port in 500 4500 1701 1194' "$INSTALLER"
grep -Fq 'chown root:multix scripts/multix-openvpn-auth' "$INSTALLER"
grep -Fq 'chmod 0750 scripts/multix-openvpn-auth' "$INSTALLER"
grep -Fq 'openvpn --genkey secret' "$INSTALLER"
grep -Fq 'verify-client-cert none' "$INSTALLER"
grep -Fq 'username-as-common-name' "$INSTALLER"
grep -Fq 'duplicate-cn' "$INSTALLER"
grep -Fq 'multix-openvpn-auth via-file' "$INSTALLER"
grep -Fq '10.8.0.0/24 -o "$WAN_IF"' "$INSTALLER"
grep -Fq '192.168.42.0/24' "$INSTALLER"
grep -Fq 'check_firewall_is_clean' "$INSTALLER"
grep -Fq 'iptables-save' "$INSTALLER"
grep -Fq 'nft list ruleset' "$INSTALLER"
grep -Fq 'firewalld nftables' "$INSTALLER"
grep -Fq 'getent ahostsv6 "$DOMAIN"' "$INSTALLER"
grep -Fq 'Remove the AAAA record' "$INSTALLER"
grep -Fq 'libstrongswan-standard-plugins' "$INSTALLER"
grep -Fq 'multi-x-l2tp-diagnose' "$INSTALLER"
grep -Fq 'systemctl restart strongswan-starter xl2tpd' "$INSTALLER"
ipsec_config_line="$(grep -nF 'cat > /etc/ipsec.conf' "$INSTALLER" | cut -d: -f1)"
xl2tp_config_line="$(grep -nF 'cat > /etc/xl2tpd/xl2tpd.conf' "$INSTALLER" | cut -d: -f1)"
restart_line="$(grep -nF 'systemctl restart strongswan-starter xl2tpd' "$INSTALLER" | cut -d: -f1)"
[[ "$restart_line" -gt "$ipsec_config_line" && "$restart_line" -gt "$xl2tp_config_line" ]]

# Credentials are printed to the interactive terminal only, never to the tee log.
terminal_line="$(grep -nF 'exec >/dev/tty 2>&1' "$INSTALLER" | cut -d: -f1)"
password_line="$(grep -nF 'echo "Admin password:' "$INSTALLER" | cut -d: -f1)"
[[ -n "$terminal_line" && -n "$password_line" && "$terminal_line" -lt "$password_line" ]]

bash -n "$INSTALLER"
echo "Installer preflight and credential-output checks passed"

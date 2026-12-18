#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
LOG=/var/log/multi-x-install.log
mkdir -p /var/log
touch "$LOG"
exec > >(tee -a "$LOG") 2>&1
trap 'rc=$?; echo "[ERROR] line $LINENO, exit $rc. Log: $LOG"; exit "$rc"' ERR
die(){ echo "[FATAL] $*" >&2; exit 1; }
INSTALL_REF="${MULTIX_INSTALL_REF:-main}"
[[ "$INSTALL_REF" =~ ^[A-Za-z0-9._/-]+$ && "$INSTALL_REF" != -* && "$INSTALL_REF" != *..* ]] || die "Invalid MULTIX_INSTALL_REF."
check_l2tp_subnet_is_free(){
  python3 - <<'PY'
import ipaddress
import subprocess
targets = [
    ("L2TP", ipaddress.ip_network("192.168.42.0/24")),
    ("OpenVPN", ipaddress.ip_network("10.8.0.0/24")),
]
checks = [
    ("route", ["ip", "-4", "route", "show", "table", "all"]),
    ("address", ["ip", "-o", "-4", "addr", "show"]),
]
for kind, command in checks:
    result = subprocess.run(command, check=False, capture_output=True, text=True)
    if result.returncode:
        raise SystemExit(f"Cannot inspect IPv4 {kind}s; refusing to risk a VPN subnet conflict.")
    for line in result.stdout.splitlines():
        fields = line.split()
        if kind == "address":
            candidates = [
                fields[index + 1]
                for index, field in enumerate(fields[:-1])
                if field == "inet"
            ]
        else:
            candidates = fields
        for field in candidates:
            if kind == "route" and field in {"local", "broadcast", "unicast", "blackhole", "throw", "unreachable", "prohibit", "default", "via", "dev", "proto", "scope", "src", "metric", "table", "onlink"}:
                continue
            try:
                network = ipaddress.ip_network(field, strict=False)
            except ValueError:
                continue
            if network.version != 4:
                continue
            for name, target in targets:
                if network.overlaps(target):
                    raise SystemExit(
                        f"{name} subnet {target} overlaps existing IPv4 {kind} {network}; "
                        "use a VPS whose existing network does not overlap this pool."
                    )
for name, target in targets:
    print(f"{name} subnet {target} does not overlap existing IPv4 routes or interface addresses.")
PY
}
check_firewall_is_clean(){
  for svc in ufw firewalld nftables; do
    systemctl is-active --quiet "$svc" 2>/dev/null && die "$svc is active; installer refuses to modify an existing firewall."
  done
  if command -v iptables-save >/dev/null 2>&1 && iptables-save 2>/dev/null | grep -qE '^-A '; then
    die "Existing iptables rules were found; installer will not modify an existing firewall policy."
  fi
  # A host may have provider-managed nftables rules (for example, an
  # outbound-abuse guard). Their mere presence is not a reason to abort:
  # this installer adds only explicitly tagged MULTI-X rules via
  # iptables-nft and never flushes or replaces the native nftables ruleset.
  # Keep the existing UFW/firewalld/nftables-service and iptables checks
  # above as hard stops; report native rules so the operator is informed.
  if command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -q .; then
    echo "[INFO] Existing native nftables rules detected; preserving them and adding only MULTI-X-tagged rules."
  fi
}
escape_ipsec_psk(){ printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
[[ -r /dev/tty ]] || die "Run this installer from an interactive terminal."
exec 3</dev/tty

[[ $EUID -eq 0 ]] || die "Run as root."
. /etc/os-release
[[ "$ID" == ubuntu ]] || die "Only Ubuntu is supported."
case "$VERSION_ID" in 22.04|24.04) ;; *) die "Ubuntu 22.04 or 24.04 is required." ;; esac
[[ "$(dpkg --print-architecture)" == amd64 ]] || die "Only amd64 is supported."

# Package post-install scripts can auto-start VPN daemons and create stock
# configuration files. Do not mistake those package defaults for a pre-existing
# VPN deployment. Refuse only when there are signs of an actual configured
# service or an existing MULTI-X installation.
# On Ubuntu/Debian, openvpn.service is a package umbrella unit and may
# report "active" even when no VPN server instance is running. Do not treat
# that unit as an existing deployment. Only reject active per-instance units.
while read -r svc _; do
  [[ -n "$svc" ]] || continue
  case "$svc" in
    openvpn@*.service|openvpn-server@*.service)
      die "$svc is active; stop and inspect the existing VPN instance before installing."
      ;;
  esac
done < <(systemctl list-units --type=service --state=active --no-legend 'openvpn@*.service' 'openvpn-server@*.service' 2>/dev/null || true)
if grep -Eq '^[[:space:]]*conn[[:space:]]+[^#[:space:]]+' /etc/ipsec.conf 2>/dev/null ||
   grep -Eq '^[[:space:]]*[^#[:space:]][^:]*:[[:space:]]*(PSK|RSA|EAP)' /etc/ipsec.secrets 2>/dev/null; then
  die "Existing configured IPsec connections/secrets found; refusing to overwrite an existing VPN."
fi
if systemctl is-active --quiet strongswan-starter 2>/dev/null; then
  echo "[INFO] strongswan-starter is active without configured connections; treating it as package-started default."
fi
if [[ -e /etc/xl2tpd/xl2tpd.conf ]] && {
  grep -Eiq '^[[:space:]]*(ip range|local ip|pppoptfile|require chap|require pap|refuse chap|refuse pap)[[:space:]]*=' /etc/xl2tpd/xl2tpd.conf ||
  grep -Eiq '^[[:space:]]*\[(lns|lac)([[:space:]]|])' /etc/xl2tpd/xl2tpd.conf
}; then
  die "Existing configured xl2tpd settings found; refusing to overwrite an existing VPN."
fi
# xl2tpd may be auto-started by its Debian package after an earlier interrupted
# install. If it has no LNS/LAC configuration, it is only the package default;
# stop it so the UDP 1701 availability check is meaningful. A configured
# instance is rejected above and is never stopped here.
if systemctl is-active --quiet xl2tpd 2>/dev/null; then
  echo "[INFO] xl2tpd is active without an LNS/LAC configuration; stopping package-default daemon for installation."
  systemctl stop xl2tpd
fi
[[ ! -e /etc/multi-x/openvpn ]] || die "/etc/multi-x/openvpn exists; refusing to overwrite MULTI-X OpenVPN configuration."
[[ ! -e /etc/multi-x/multi-x.env ]] || die "Existing MULTI-X configuration found; refusing to overwrite it."
check_l2tp_subnet_is_free
check_firewall_is_clean
ip link show tun0 >/dev/null 2>&1 && die "tun0 already exists; refusing to overwrite an existing OpenVPN tunnel."
for port in 500 4500 1701; do
  ss -H -lun 2>/dev/null | awk '{print $5}' | grep -Eq "[:.]$port$" && die "UDP port $port is already in use."
done
ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]1194$" && die "TCP port 1194 is already in use."

echo "MULTI-X clean-server installer"
read -r -p "Panel domain (DNS A record must point to this VPS): " DOMAIN <&3
[[ "$DOMAIN" =~ ^[A-Za-z0-9.-]+$ && "$DOMAIN" == *.* ]] || die "A valid fully-qualified domain is required."
# glibc getent ahostsv6 may return IPv4 A records as IPv4-mapped
# IPv6 addresses (::ffff:a.b.c.d). Those are not DNS AAAA records.
# Reject only native IPv6 answers; do not mistake mapped IPv4 for AAAA.
if getent ahostsv6 "$DOMAIN" 2>/dev/null | awk '{print $1}' | python3 -c '
import ipaddress
import sys
for value in sys.stdin:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        continue
    if address.version == 6 and address.ipv4_mapped is None:
        raise SystemExit(0)
raise SystemExit(1)
'; then
  die "An AAAA record exists for $DOMAIN, but this installer configures IPv4 only. Remove the AAAA record before continuing."
fi
read -r -p "Let's Encrypt email: " EMAIL <&3
[[ "$EMAIL" == *@*.* ]] || die "A valid email is required."
read -r -p "Panel administrator username [admin]: " ADMIN_USER <&3
read -r -p "Server location label (optional, e.g. Amsterdam, NL): " SERVER_LOCATION <&3
SERVER_LOCATION_RE='^[A-Za-z0-9 ,._-]{0,120}$'
[[ "$SERVER_LOCATION" =~ $SERVER_LOCATION_RE ]] || die "Server location must use simple letters, numbers, spaces or , . _ -."
[[ "$ADMIN_USER" =~ ^[A-Za-z0-9_.-]{2,48}$ ]] || die "Invalid administrator username."
for port in 80 443; do
  ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$port$" && die "TCP port $port is already in use."
done
read -r -p "ZarinPal merchant ID (optional, Enter to disable online gateway): " ZARINPAL_MERCHANT_ID <&3
if [[ -n "$ZARINPAL_MERCHANT_ID" && ! "$ZARINPAL_MERCHANT_ID" =~ ^[A-Za-z0-9_-]{8,80}$ ]]; then die "Invalid ZarinPal merchant ID format."; fi
ZARINPAL_SANDBOX=0
if [[ -n "$ZARINPAL_MERCHANT_ID" ]]; then
  read -r -p "Use ZarinPal sandbox? [y/N]: " SANDBOX_ANSWER <&3
  [[ "$SANDBOX_ANSWER" =~ ^[Yy]$ ]] && ZARINPAL_SANDBOX=1
fi
read -r -p "Telegram bot token (optional, Enter to skip): " BOT_TOKEN <&3
if [[ -n "$BOT_TOKEN" && ! "$BOT_TOKEN" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ ]]; then die "Invalid Telegram bot token format."; fi
ADMIN_IDS=""
if [[ -n "$BOT_TOKEN" ]]; then
  read -r -p "Telegram numeric administrator IDs (comma-separated): " ADMIN_IDS <&3
  [[ "$ADMIN_IDS" =~ ^[0-9]+(,[0-9]+)*$ ]] || die "Valid numeric Telegram administrator IDs are required."
fi
read -r -s -p "L2TP/IPsec pre-shared key (IPsec PSK, any length; avoid line breaks): " IPSEC_PSK <&3
echo
[[ -n "$IPSEC_PSK" ]] || die "IPsec PSK cannot be empty."

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl git openssl nginx certbot python3-certbot-nginx python3 python3-venv python3-pip strongswan-starter libstrongswan-standard-plugins xl2tpd ppp openvpn wireguard-tools nftables iptables iptables-persistent

WAN_IF=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[[ -n "$WAN_IF" ]] || die "Could not detect the default IPv4 egress interface."
SERVER_IP=$(curl -4fsS --max-time 8 https://api.ipify.org || hostname -I | awk '{print $1}')
[[ -n "$SERVER_IP" ]] || die "Could not determine public IPv4."
DOMAIN_IP=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1 {print $1}')
[[ "$DOMAIN_IP" == "$SERVER_IP" ]] || die "DNS for $DOMAIN must resolve directly to $SERVER_IP before installation (disable proxying during setup)."

APP_DIR=/opt/multi-x
[[ ! -e "$APP_DIR" ]] || die "$APP_DIR already exists; refusing to overwrite."
# The installer starts with umask 077 to protect secrets, but that umask must
# not make the application checkout or virtualenv inaccessible/non-executable.
# Use a normal software-tree umask while cloning and building the venv; restore
# the restrictive umask before creating credentials and private configuration.
umask 022
git clone --depth 1 --single-branch --branch "$INSTALL_REF" https://github.com/amiinnoriizade-lang/multi-x.git "$APP_DIR"
chmod 0755 "$APP_DIR"
cd "$APP_DIR"
getent group multix >/dev/null 2>&1 || groupadd --system multix
id multix >/dev/null 2>&1 || useradd --system --gid multix --no-create-home --shell /usr/sbin/nologin multix
getent group multix-openvpn >/dev/null 2>&1 || groupadd --system multix-openvpn
id multi-x-openvpn >/dev/null 2>&1 || useradd --system --gid multix-openvpn --no-create-home --shell /usr/sbin/nologin multi-x-openvpn
usermod -a -G multix-openvpn multix
install -d -o root -g multix -m 2770 /var/lib/multi-x
install -d -o root -g multix-openvpn -m 2770 /var/lib/multi-x-openvpn
install -d -o multix -g multix -m 2770 /var/lib/multi-x/receipts
install -d -o root -g root -m 0700 /etc/multi-x
install -d -o root -g root -m 0700 /etc/multi-x/wireguard
printf 'wireguard\ntun\n' > /etc/modules-load.d/multi-x-wireguard.conf
modprobe wireguard || die "WireGuard kernel module could not be loaded."
modprobe tun || die "TUN kernel module could not be loaded."
[[ -c /dev/net/tun ]] || die "/dev/net/tun is unavailable; OpenVPN cannot start."
install -d -o root -g multix -m 0750 /run/l2tp-online
install -m 0644 "$APP_DIR/systemd/multi-x.conf" /etc/tmpfiles.d/multi-x.conf
systemd-tmpfiles --create /etc/tmpfiles.d/multi-x.conf
python3 -m venv "$APP_DIR/.venv"
# Ensure the interpreter and scripts remain executable even on hosts whose
# filesystem/umask defaults interfere with venv's copied interpreter.
chmod 0755 "$APP_DIR/.venv" "$APP_DIR/.venv/bin"
chmod 0755 "$APP_DIR/.venv/bin/python" "$APP_DIR/.venv/bin/python3" "$APP_DIR/.venv/bin/python3.12" 2>/dev/null || true
"$APP_DIR/.venv/bin/python" -m pip install --upgrade pip
"$APP_DIR/.venv/bin/python" -m pip install -r requirements.txt
# Runtime services use the unprivileged multix account; make code and venv
# traversable/readable without exposing generated secrets (stored under /etc).
chmod -R a+rX "$APP_DIR"
umask 077

SESSION_SECRET=$(openssl rand -hex 48)
ADMIN_PASSWORD=$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-32)
cat > /etc/multi-x/multi-x.env <<EOF
MULTIX_SESSION_SECRET=$SESSION_SECRET
MULTIX_ADMIN_USER=$ADMIN_USER
MULTIX_ADMIN_PASSWORD=$ADMIN_PASSWORD
MULTIX_DB=/var/lib/multi-x/multix.sqlite3
MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3
MULTIX_CHAP_SECRETS=/etc/ppp/chap-secrets
MULTIX_ONLINE_DIR=/run/l2tp-online
MULTIX_RECEIPTS_DIR=/var/lib/multi-x/receipts
MULTIX_PUBLIC_URL=https://$DOMAIN
MULTIX_SERVER_LOCATION="$SERVER_LOCATION"
MULTIX_ZARINPAL_MERCHANT_ID=$ZARINPAL_MERCHANT_ID
MULTIX_ZARINPAL_SANDBOX=$ZARINPAL_SANDBOX
MULTIX_TELEGRAM_BOT_TOKEN=$BOT_TOKEN
MULTIX_TELEGRAM_ADMIN_IDS=$ADMIN_IDS
EOF
chmod 600 /etc/multi-x/multi-x.env
runuser -u multix -- env MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3 \
  "$APP_DIR/.venv/bin/python" -c 'import os, openvpn_engine; openvpn_engine.init_schema(os.environ["MULTIX_OPENVPN_DB"])'
chown multix:multix-openvpn /var/lib/multi-x-openvpn/openvpn.sqlite3
chmod 0660 /var/lib/multi-x-openvpn/openvpn.sqlite3

cat > /etc/ipsec.conf <<'EOF'
config setup
    uniqueids=no
conn L2TP-PSK
    keyexchange=ikev1
    type=transport
    authby=psk
    left=%defaultroute
    leftprotoport=17/1701
    right=%any
    rightprotoport=17/%any
    ike=aes256-sha1-modp2048,aes128-sha1-modp2048
    esp=aes256-sha1
    forceencaps=yes
    dpdaction=clear
    dpddelay=30s
    rekey=no
    auto=add
EOF
IPSEC_PSK_ESCAPED=$(escape_ipsec_psk "$IPSEC_PSK")
printf ': PSK "%s"\n' "$IPSEC_PSK_ESCAPED" > /etc/ipsec.secrets
unset IPSEC_PSK IPSEC_PSK_ESCAPED
chmod 600 /etc/ipsec.secrets

install -d -m 0755 /etc/xl2tpd
cat > /etc/xl2tpd/xl2tpd.conf <<'EOF'
[global]
port = 1701
[lns default]
ip range = 192.168.42.10-192.168.42.250
local ip = 192.168.42.1
require authentication = yes
name = l2tp-server
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
EOF
cat > /etc/ppp/options.xl2tpd <<'EOF'
ipcp-accept-local
ipcp-accept-remote
ms-dns 1.1.1.1
ms-dns 8.8.8.8
noccp
auth
refuse-pap
refuse-chap
refuse-eap
require-mschap-v2
require-mppe-128
name l2tp-server
mtu 1400
mru 1400
lock
proxyarp
connect-delay 5000
lcp-echo-interval 30
lcp-echo-failure 4
EOF
if [[ ! -e /etc/ppp/chap-secrets ]]; then
  printf '# MULTI-X managed L2TP users. Managed entries are added by the panel.\n' > /etc/ppp/chap-secrets
fi
chmod 600 /etc/ppp/chap-secrets
install -m 0750 scripts/multix-ppp-up /etc/ppp/ip-up.d/99-multix
install -m 0750 scripts/multix-ppp-down /etc/ppp/ip-down.d/99-multix
install -m 0755 scripts/multix-l2tp-diagnose /usr/local/sbin/multi-x-l2tp-diagnose

# OpenVPN certificate material and server configuration.
OPENVPN_DIR=/etc/multi-x/openvpn
install -d -o root -g multix-openvpn -m 0750 "$OPENVPN_DIR"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/ca.key"
openssl req -x509 -new -key "$OPENVPN_DIR/ca.key" -sha256 -days 3650 \
  -subj "/CN=MULTI-X OpenVPN CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$OPENVPN_DIR/ca.crt"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/server.key"
openssl req -new -key "$OPENVPN_DIR/server.key" -subj "/CN=$DOMAIN" -out "$OPENVPN_DIR/server.csr"
cat > "$OPENVPN_DIR/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$DOMAIN,IP:$SERVER_IP
EOF
openssl x509 -req -in "$OPENVPN_DIR/server.csr" -CA "$OPENVPN_DIR/ca.crt" \
  -CAkey "$OPENVPN_DIR/ca.key" -CAcreateserial -out "$OPENVPN_DIR/server.crt" \
  -days 3650 -sha256 -extfile "$OPENVPN_DIR/server.ext"
chown root:root "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
chmod 0600 "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
rm -f "$OPENVPN_DIR/server.csr" "$OPENVPN_DIR/server.ext" "$OPENVPN_DIR/ca.srl"
openvpn --genkey secret "$OPENVPN_DIR/ta.key"
chown root:multix-openvpn "$OPENVPN_DIR" "$OPENVPN_DIR"/*
chmod 0750 "$OPENVPN_DIR"
chmod 0640 "$OPENVPN_DIR/ca.crt" "$OPENVPN_DIR/server.crt" "$OPENVPN_DIR/ta.key"
cat > "$OPENVPN_DIR/server.conf" <<EOF
port 1194
proto tcp4-server
dev tun0
topology subnet
server 10.8.0.0 255.255.255.0
ifconfig-pool-persist /var/lib/multi-x-openvpn/ipp.txt 600
ca $OPENVPN_DIR/ca.crt
cert $OPENVPN_DIR/server.crt
key $OPENVPN_DIR/server.key
dh none
ecdh-curve prime256v1
tls-crypt $OPENVPN_DIR/ta.key
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
verify-client-cert none
# Keep the login username separate from the TLS Common Name: OpenVPN limits
# username-as-common-name to 64 characters; stock OpenVPN credential fields accept 127 bytes.
duplicate-cn
script-security 2
auth-user-pass-verify /opt/multi-x/scripts/multix-openvpn-auth via-file
client-connect /opt/multi-x/scripts/multix-openvpn-connect
client-disconnect /opt/multi-x/scripts/multix-openvpn-disconnect
max-clients 250
keepalive 10 60
persist-key
persist-tun
user multi-x-openvpn
group multix-openvpn
status /run/multi-x-openvpn/status.log 1
status-version 2
management /run/multi-x-openvpn/mgmt.sock unix
push "redirect-gateway def1"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.8.8"
verb 3
EOF
chown root:multix-openvpn "$OPENVPN_DIR/server.conf"
chmod 0640 "$OPENVPN_DIR/server.conf"
chown root:multix-openvpn scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
chmod 0750 scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
{
  cat <<EOF
client
dev tun
proto tcp4-client
remote $DOMAIN 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.2
auth SHA256
auth-user-pass
auth-nocache
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
verb 3
<ca>
EOF
  cat "$OPENVPN_DIR/ca.crt"
  printf '</ca>\n<tls-crypt>\n'
  cat "$OPENVPN_DIR/ta.key"
  printf '</tls-crypt>\n'
} > "$OPENVPN_DIR/client-template.ovpn"
chown root:multix-openvpn "$OPENVPN_DIR/client-template.ovpn"
chmod 0640 "$OPENVPN_DIR/client-template.ovpn"

cat > /etc/sysctl.d/90-multi-x.conf <<'EOF'
net.ipv4.ip_forward=1
EOF
sysctl --system

for rule in \
  "-p udp --dport 500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p udp --dport 4500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 1194 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 80 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 443 -m comment --comment MULTI-X -j ACCEPT"; do
  # shellcheck disable=SC2086
  iptables -C INPUT $rule 2>/dev/null || iptables -I INPUT 1 $rule
done
iptables -C INPUT -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
iptables -C FORWARD -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
netfilter-persistent save

install -m 0644 systemd/multi-x-wireguard@.service /etc/systemd/system/multi-x-wireguard@.service
install -m 0644 systemd/multi-x-wireguard-boot.service /etc/systemd/system/multi-x-wireguard-boot.service
install -m 0644 systemd/multi-x-engine.service /etc/systemd/system/multi-x-engine.service
install -m 0644 systemd/multi-x-web.service /etc/systemd/system/multi-x-web.service
install -m 0644 systemd/multi-x-accounting.service /etc/systemd/system/multi-x-accounting.service
install -m 0644 systemd/multi-x-openvpn.service /etc/systemd/system/multi-x-openvpn.service
install -m 0644 systemd/multi-x-openvpn-accounting.service /etc/systemd/system/multi-x-openvpn-accounting.service
install -m 0644 systemd/multi-x-bot.service /etc/systemd/system/multi-x-bot.service
cat > /etc/nginx/sites-available/multi-x <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    client_max_body_size 6m;
    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
ln -sfn /etc/nginx/sites-available/multi-x /etc/nginx/sites-enabled/multi-x
rm -f /etc/nginx/sites-enabled/default
nginx -t

systemctl daemon-reload
# Debian package post-install scripts may start these daemons before our
# configuration is written. Restart explicitly so the generated config loads.
systemctl enable strongswan-starter xl2tpd
systemctl restart strongswan-starter xl2tpd
systemctl enable --now multi-x-engine multi-x-accounting multi-x-web nginx multi-x-wireguard-boot
systemctl enable --now multi-x-openvpn
systemctl enable --now multi-x-openvpn-accounting
if [[ -n "$BOT_TOKEN" ]]; then systemctl enable --now multi-x-bot; fi

# Do not declare installation successful merely because systemd accepted the
# unit start request. Wait for the ASGI app behind nginx and fail with useful
# diagnostics instead of leaving the operator with a silent 502 page.
WEB_READY=0
for attempt in {1..30}; do
  if curl --silent --show-error --fail --max-time 3 \
      -H "Host: $DOMAIN" http://127.0.0.1:8765/ >/dev/null 2>&1; then
    WEB_READY=1
    break
  fi
  sleep 2
done
if [[ "$WEB_READY" != 1 ]]; then
  echo "[ERROR] MULTI-X web application did not become ready on 127.0.0.1:8765."
  echo "===== multi-x-web status ====="
  systemctl --no-pager --full status multi-x-web || true
  echo "===== multi-x-web journal ====="
  journalctl -u multi-x-web -n 100 --no-pager || true
  echo "===== multi-x-engine status ====="
  systemctl --no-pager --full status multi-x-engine || true
  echo "===== multi-x-engine journal ====="
  journalctl -u multi-x-engine -n 60 --no-pager || true
  die "Web health check failed; SSL setup was not attempted."
fi

certbot --nginx --non-interactive --agree-tos --redirect -m "$EMAIL" -d "$DOMAIN"
systemctl reload nginx

exec >/dev/tty 2>&1
echo
echo "================ MULTI-X INSTALL COMPLETE ================"
echo "Panel URL:       https://$DOMAIN/"
echo "Admin username:  $ADMIN_USER"
echo "Admin password:  $ADMIN_PASSWORD"
echo "Server IPv4:     $SERVER_IP"
echo "IPsec PSK:       configured (not displayed; keep the value you entered securely)"
echo "Online gateway:  $([[ -n "$ZARINPAL_MERCHANT_ID" ]] && echo "ZarinPal configured" || echo "disabled (no merchant ID)")"
echo "L2TP subnet:     192.168.42.0/24"
echo "Egress interface: $WAN_IF"
echo "Log file:        $LOG"
echo "L2TP diagnostics: sudo multi-x-l2tp-diagnose"
echo "Save the admin password and the IPsec PSK you entered securely. The PSK is never printed or written to the install log."
echo "==========================================================="

[[ "$SERVER_LOCATION" =~ $SERVER_LOCATION_RE ]] || die "Server location must use simple letters, numbers, spaces or , . _ -."
[[ -n "$ADMIN_USER" ]] || ADMIN_USER=admin
[[ "$ADMIN_USER" =~ ^[A-Za-z0-9_.-]{2,48}$ ]] || die "Invalid administrator username."
for port in 80 443; do
  ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$port$" && die "TCP port $port is already in use."
done
read -r -p "ZarinPal merchant ID (optional, Enter to disable online gateway): " ZARINPAL_MERCHANT_ID <&3
if [[ -n "$ZARINPAL_MERCHANT_ID" && ! "$ZARINPAL_MERCHANT_ID" =~ ^[A-Za-z0-9_-]{8,80}$ ]]; then die "Invalid ZarinPal merchant ID format."; fi
ZARINPAL_SANDBOX=0
if [[ -n "$ZARINPAL_MERCHANT_ID" ]]; then
  read -r -p "Use ZarinPal sandbox? [y/N]: " SANDBOX_ANSWER <&3
  [[ "$SANDBOX_ANSWER" =~ ^[Yy]$ ]] && ZARINPAL_SANDBOX=1
fi
read -r -p "Telegram bot token (optional, Enter to skip): " BOT_TOKEN <&3
if [[ -n "$BOT_TOKEN" && ! "$BOT_TOKEN" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ ]]; then die "Invalid Telegram bot token format."; fi
ADMIN_IDS=""
if [[ -n "$BOT_TOKEN" ]]; then
  read -r -p "Telegram numeric administrator IDs (comma-separated): " ADMIN_IDS <&3
  [[ "$ADMIN_IDS" =~ ^[0-9]+(,[0-9]+)*$ ]] || die "Valid numeric Telegram administrator IDs are required."
fi
read -r -s -p "L2TP/IPsec pre-shared key (IPsec PSK, any length; avoid line breaks): " IPSEC_PSK <&3
echo
[[ -n "$IPSEC_PSK" ]] || die "IPsec PSK cannot be empty."

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl git openssl nginx certbot python3-certbot-nginx python3 python3-venv python3-pip strongswan-starter libstrongswan-standard-plugins xl2tpd ppp openvpn wireguard-tools nftables iptables iptables-persistent

WAN_IF=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[[ -n "$WAN_IF" ]] || die "Could not detect the default IPv4 egress interface."
SERVER_IP=$(curl -4fsS --max-time 8 https://api.ipify.org || hostname -I | awk '{print $1}')
[[ -n "$SERVER_IP" ]] || die "Could not determine public IPv4."
DOMAIN_IP=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1 {print $1}')
[[ "$DOMAIN_IP" == "$SERVER_IP" ]] || die "DNS for $DOMAIN must resolve directly to $SERVER_IP before installation (disable proxying during setup)."

APP_DIR=/opt/multi-x
[[ ! -e "$APP_DIR" ]] || die "$APP_DIR already exists; refusing to overwrite."
# The installer starts with umask 077 to protect secrets, but that umask must
# not make the application checkout or virtualenv inaccessible/non-executable.
# Use a normal software-tree umask while cloning and building the venv; restore
# the restrictive umask before creating credentials and private configuration.
umask 022
git clone --depth 1 --single-branch --branch "$INSTALL_REF" https://github.com/amiinnoriizade-lang/multi-x.git "$APP_DIR"
chmod 0755 "$APP_DIR"
cd "$APP_DIR"
getent group multix >/dev/null 2>&1 || groupadd --system multix
id multix >/dev/null 2>&1 || useradd --system --gid multix --no-create-home --shell /usr/sbin/nologin multix
getent group multix-openvpn >/dev/null 2>&1 || groupadd --system multix-openvpn
id multi-x-openvpn >/dev/null 2>&1 || useradd --system --gid multix-openvpn --no-create-home --shell /usr/sbin/nologin multi-x-openvpn
usermod -a -G multix-openvpn multix
install -d -o root -g multix -m 2770 /var/lib/multi-x
install -d -o root -g multix-openvpn -m 2770 /var/lib/multi-x-openvpn
install -d -o multix -g multix -m 2770 /var/lib/multi-x/receipts
install -d -o root -g root -m 0700 /etc/multi-x
install -d -o root -g root -m 0700 /etc/multi-x/wireguard
printf 'wireguard\ntun\n' > /etc/modules-load.d/multi-x-wireguard.conf
modprobe wireguard || die "WireGuard kernel module could not be loaded."
modprobe tun || die "TUN kernel module could not be loaded."
[[ -c /dev/net/tun ]] || die "/dev/net/tun is unavailable; OpenVPN cannot start."
install -d -o root -g multix -m 0750 /run/l2tp-online
install -m 0644 "$APP_DIR/systemd/multi-x.conf" /etc/tmpfiles.d/multi-x.conf
systemd-tmpfiles --create /etc/tmpfiles.d/multi-x.conf
python3 -m venv "$APP_DIR/.venv"
# Ensure the interpreter and scripts remain executable even on hosts whose
# filesystem/umask defaults interfere with venv's copied interpreter.
chmod 0755 "$APP_DIR/.venv" "$APP_DIR/.venv/bin"
chmod 0755 "$APP_DIR/.venv/bin/python" "$APP_DIR/.venv/bin/python3" "$APP_DIR/.venv/bin/python3.12" 2>/dev/null || true
"$APP_DIR/.venv/bin/python" -m pip install --upgrade pip
"$APP_DIR/.venv/bin/python" -m pip install -r requirements.txt
# Runtime services use the unprivileged multix account; make code and venv
# traversable/readable without exposing generated secrets (stored under /etc).
chmod -R a+rX "$APP_DIR"
umask 077

SESSION_SECRET=$(openssl rand -hex 48)
ADMIN_PASSWORD=$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-32)
cat > /etc/multi-x/multi-x.env <<EOF
MULTIX_SESSION_SECRET=$SESSION_SECRET
MULTIX_ADMIN_USER=$ADMIN_USER
MULTIX_ADMIN_PASSWORD=$ADMIN_PASSWORD
MULTIX_DB=/var/lib/multi-x/multix.sqlite3
MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3
MULTIX_CHAP_SECRETS=/etc/ppp/chap-secrets
MULTIX_ONLINE_DIR=/run/l2tp-online
MULTIX_RECEIPTS_DIR=/var/lib/multi-x/receipts
MULTIX_PUBLIC_URL=https://$DOMAIN
MULTIX_SERVER_LOCATION="$SERVER_LOCATION"
MULTIX_ZARINPAL_MERCHANT_ID=$ZARINPAL_MERCHANT_ID
MULTIX_ZARINPAL_SANDBOX=$ZARINPAL_SANDBOX
MULTIX_TELEGRAM_BOT_TOKEN=$BOT_TOKEN
MULTIX_TELEGRAM_ADMIN_IDS=$ADMIN_IDS
EOF
chmod 600 /etc/multi-x/multi-x.env
runuser -u multix -- env MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3 \
  "$APP_DIR/.venv/bin/python" -c 'import os, openvpn_engine; openvpn_engine.init_schema(os.environ["MULTIX_OPENVPN_DB"])'
chown multix:multix-openvpn /var/lib/multi-x-openvpn/openvpn.sqlite3
chmod 0660 /var/lib/multi-x-openvpn/openvpn.sqlite3

cat > /etc/ipsec.conf <<'EOF'
config setup
    uniqueids=no
conn L2TP-PSK
    keyexchange=ikev1
    type=transport
    authby=psk
    left=%defaultroute
    leftprotoport=17/1701
    right=%any
    rightprotoport=17/%any
    ike=aes256-sha1-modp2048,aes128-sha1-modp2048
    esp=aes256-sha1
    forceencaps=yes
    dpdaction=clear
    dpddelay=30s
    rekey=no
    auto=add
EOF
IPSEC_PSK_ESCAPED=$(escape_ipsec_psk "$IPSEC_PSK")
printf ': PSK "%s"\n' "$IPSEC_PSK_ESCAPED" > /etc/ipsec.secrets
unset IPSEC_PSK IPSEC_PSK_ESCAPED
chmod 600 /etc/ipsec.secrets

install -d -m 0755 /etc/xl2tpd
cat > /etc/xl2tpd/xl2tpd.conf <<'EOF'
[global]
port = 1701
[lns default]
ip range = 192.168.42.10-192.168.42.250
local ip = 192.168.42.1
require authentication = yes
name = l2tp-server
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
EOF
cat > /etc/ppp/options.xl2tpd <<'EOF'
ipcp-accept-local
ipcp-accept-remote
ms-dns 1.1.1.1
ms-dns 8.8.8.8
noccp
auth
refuse-pap
refuse-chap
refuse-eap
require-mschap-v2
require-mppe-128
name l2tp-server
mtu 1400
mru 1400
lock
proxyarp
connect-delay 5000
lcp-echo-interval 30
lcp-echo-failure 4
EOF
if [[ ! -e /etc/ppp/chap-secrets ]]; then
  printf '# MULTI-X managed L2TP users. Managed entries are added by the panel.\n' > /etc/ppp/chap-secrets
fi
chmod 600 /etc/ppp/chap-secrets
install -m 0750 scripts/multix-ppp-up /etc/ppp/ip-up.d/99-multix
install -m 0750 scripts/multix-ppp-down /etc/ppp/ip-down.d/99-multix
install -m 0755 scripts/multix-l2tp-diagnose /usr/local/sbin/multi-x-l2tp-diagnose

# OpenVPN certificate material and server configuration.
OPENVPN_DIR=/etc/multi-x/openvpn
install -d -o root -g multix-openvpn -m 0750 "$OPENVPN_DIR"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/ca.key"
openssl req -x509 -new -key "$OPENVPN_DIR/ca.key" -sha256 -days 3650 \
  -subj "/CN=MULTI-X OpenVPN CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$OPENVPN_DIR/ca.crt"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/server.key"
openssl req -new -key "$OPENVPN_DIR/server.key" -subj "/CN=$DOMAIN" -out "$OPENVPN_DIR/server.csr"
cat > "$OPENVPN_DIR/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$DOMAIN,IP:$SERVER_IP
EOF
openssl x509 -req -in "$OPENVPN_DIR/server.csr" -CA "$OPENVPN_DIR/ca.crt" \
  -CAkey "$OPENVPN_DIR/ca.key" -CAcreateserial -out "$OPENVPN_DIR/server.crt" \
  -days 3650 -sha256 -extfile "$OPENVPN_DIR/server.ext"
chown root:root "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
chmod 0600 "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
rm -f "$OPENVPN_DIR/server.csr" "$OPENVPN_DIR/server.ext" "$OPENVPN_DIR/ca.srl"
openvpn --genkey secret "$OPENVPN_DIR/ta.key"
chown root:multix-openvpn "$OPENVPN_DIR" "$OPENVPN_DIR"/*
chmod 0750 "$OPENVPN_DIR"
chmod 0640 "$OPENVPN_DIR/ca.crt" "$OPENVPN_DIR/server.crt" "$OPENVPN_DIR/ta.key"
cat > "$OPENVPN_DIR/server.conf" <<EOF
port 1194
proto tcp4-server
dev tun0
topology subnet
server 10.8.0.0 255.255.255.0
ifconfig-pool-persist /var/lib/multi-x-openvpn/ipp.txt 600
ca $OPENVPN_DIR/ca.crt
cert $OPENVPN_DIR/server.crt
key $OPENVPN_DIR/server.key
dh none
ecdh-curve prime256v1
tls-crypt $OPENVPN_DIR/ta.key
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
verify-client-cert none
# Keep the login username separate from the TLS Common Name: OpenVPN limits
# username-as-common-name to 64 characters; stock OpenVPN credential fields accept 127 bytes.
duplicate-cn
script-security 2
auth-user-pass-verify /opt/multi-x/scripts/multix-openvpn-auth via-file
client-connect /opt/multi-x/scripts/multix-openvpn-connect
client-disconnect /opt/multi-x/scripts/multix-openvpn-disconnect
max-clients 250
keepalive 10 60
persist-key
persist-tun
user multi-x-openvpn
group multix-openvpn
status /run/multi-x-openvpn/status.log 1
status-version 2
management /run/multi-x-openvpn/mgmt.sock unix
push "redirect-gateway def1"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.8.8"
verb 3
EOF
chown root:multix-openvpn "$OPENVPN_DIR/server.conf"
chmod 0640 "$OPENVPN_DIR/server.conf"
chown root:multix-openvpn scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
chmod 0750 scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
{
  cat <<EOF
client
dev tun
proto tcp4-client
remote $DOMAIN 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.2
auth SHA256
auth-user-pass
auth-nocache
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
verb 3
<ca>
EOF
  cat "$OPENVPN_DIR/ca.crt"
  printf '</ca>\n<tls-crypt>\n'
  cat "$OPENVPN_DIR/ta.key"
  printf '</tls-crypt>\n'
} > "$OPENVPN_DIR/client-template.ovpn"
chown root:multix-openvpn "$OPENVPN_DIR/client-template.ovpn"
chmod 0640 "$OPENVPN_DIR/client-template.ovpn"

cat > /etc/sysctl.d/90-multi-x.conf <<'EOF'
net.ipv4.ip_forward=1
EOF
sysctl --system

for rule in \
  "-p udp --dport 500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p udp --dport 4500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 1194 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 80 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 443 -m comment --comment MULTI-X -j ACCEPT"; do
  # shellcheck disable=SC2086
  iptables -C INPUT $rule 2>/dev/null || iptables -I INPUT 1 $rule
done
iptables -C INPUT -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
iptables -C FORWARD -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
netfilter-persistent save

install -m 0644 systemd/multi-x-wireguard@.service /etc/systemd/system/multi-x-wireguard@.service
install -m 0644 systemd/multi-x-wireguard-boot.service /etc/systemd/system/multi-x-wireguard-boot.service
install -m 0644 systemd/multi-x-engine.service /etc/systemd/system/multi-x-engine.service
install -m 0644 systemd/multi-x-web.service /etc/systemd/system/multi-x-web.service
install -m 0644 systemd/multi-x-accounting.service /etc/systemd/system/multi-x-accounting.service
install -m 0644 systemd/multi-x-openvpn.service /etc/systemd/system/multi-x-openvpn.service
install -m 0644 systemd/multi-x-openvpn-accounting.service /etc/systemd/system/multi-x-openvpn-accounting.service
install -m 0644 systemd/multi-x-bot.service /etc/systemd/system/multi-x-bot.service
cat > /etc/nginx/sites-available/multi-x <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    client_max_body_size 6m;
    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
ln -sfn /etc/nginx/sites-available/multi-x /etc/nginx/sites-enabled/multi-x
rm -f /etc/nginx/sites-enabled/default
nginx -t

systemctl daemon-reload
# Debian package post-install scripts may start these daemons before our
# configuration is written. Restart explicitly so the generated config loads.
systemctl enable strongswan-starter xl2tpd
systemctl restart strongswan-starter xl2tpd
systemctl enable --now multi-x-engine multi-x-accounting multi-x-web nginx multi-x-wireguard-boot
systemctl enable --now multi-x-openvpn
systemctl enable --now multi-x-openvpn-accounting
if [[ -n "$BOT_TOKEN" ]]; then systemctl enable --now multi-x-bot; fi

# Do not declare installation successful merely because systemd accepted the
# unit start request. Wait for the ASGI app behind nginx and fail with useful
# diagnostics instead of leaving the operator with a silent 502 page.
WEB_READY=0
for attempt in {1..30}; do
  if curl --silent --show-error --fail --max-time 3 \
      -H "Host: $DOMAIN" http://127.0.0.1:8765/ >/dev/null 2>&1; then
    WEB_READY=1
    break
  fi
  sleep 2
done
if [[ "$WEB_READY" != 1 ]]; then
  echo "[ERROR] MULTI-X web application did not become ready on 127.0.0.1:8765."
  echo "===== multi-x-web status ====="
  systemctl --no-pager --full status multi-x-web || true
  echo "===== multi-x-web journal ====="
  journalctl -u multi-x-web -n 100 --no-pager || true
  echo "===== multi-x-engine status ====="
  systemctl --no-pager --full status multi-x-engine || true
  echo "===== multi-x-engine journal ====="
  journalctl -u multi-x-engine -n 60 --no-pager || true
  die "Web health check failed; SSL setup was not attempted."
fi

certbot --nginx --non-interactive --agree-tos --redirect -m "$EMAIL" -d "$DOMAIN"
systemctl reload nginx

exec >/dev/tty 2>&1
echo
echo "================ MULTI-X INSTALL COMPLETE ================"
echo "Panel URL:       https://$DOMAIN/"
echo "Admin username:  $ADMIN_USER"
echo "Admin password:  $ADMIN_PASSWORD"
echo "Server IPv4:     $SERVER_IP"
echo "IPsec PSK:       configured (not displayed; keep the value you entered securely)"
echo "Online gateway:  $([[ -n "$ZARINPAL_MERCHANT_ID" ]] && echo "ZarinPal configured" || echo "disabled (no merchant ID)")"
echo "L2TP subnet:     192.168.42.0/24"
echo "Egress interface: $WAN_IF"
echo "Log file:        $LOG"
echo "L2TP diagnostics: sudo multi-x-l2tp-diagnose"
echo "Save the admin password and the IPsec PSK you entered securely. The PSK is never printed or written to the install log."
echo "==========================================================="

[[ "$SERVER_LOCATION" =~ $SERVER_LOCATION_RE ]] || die "Server location must use simple letters, numbers, spaces or , . _ -."
[[ -n "$ADMIN_USER" ]] || ADMIN_USER=admin
[[ "$ADMIN_USER" =~ ^[A-Za-z0-9_.-]{2,48}$ ]] || die "Invalid administrator username."
for port in 80 443; do
  ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$port$" && die "TCP port $port is already in use."
done
read -r -p "ZarinPal merchant ID (optional, Enter to disable online gateway): " ZARINPAL_MERCHANT_ID <&3
if [[ -n "$ZARINPAL_MERCHANT_ID" && ! "$ZARINPAL_MERCHANT_ID" =~ ^[A-Za-z0-9_-]{8,80}$ ]]; then die "Invalid ZarinPal merchant ID format."; fi
ZARINPAL_SANDBOX=0
if [[ -n "$ZARINPAL_MERCHANT_ID" ]]; then
  read -r -p "Use ZarinPal sandbox? [y/N]: " SANDBOX_ANSWER <&3
  [[ "$SANDBOX_ANSWER" =~ ^[Yy]$ ]] && ZARINPAL_SANDBOX=1
fi
read -r -p "Telegram bot token (optional, Enter to skip): " BOT_TOKEN <&3
if [[ -n "$BOT_TOKEN" && ! "$BOT_TOKEN" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ ]]; then die "Invalid Telegram bot token format."; fi
ADMIN_IDS=""
if [[ -n "$BOT_TOKEN" ]]; then
  read -r -p "Telegram numeric administrator IDs (comma-separated): " ADMIN_IDS <&3
  [[ "$ADMIN_IDS" =~ ^[0-9]+(,[0-9]+)*$ ]] || die "Valid numeric Telegram administrator IDs are required."
fi
read -r -s -p "L2TP/IPsec pre-shared key (IPsec PSK, any length; avoid line breaks): " IPSEC_PSK <&3
echo
[[ -n "$IPSEC_PSK" ]] || die "IPsec PSK cannot be empty."

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl git openssl nginx certbot python3-certbot-nginx python3 python3-venv python3-pip strongswan-starter libstrongswan-standard-plugins xl2tpd ppp openvpn wireguard-tools nftables iptables iptables-persistent

WAN_IF=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[[ -n "$WAN_IF" ]] || die "Could not detect the default IPv4 egress interface."
SERVER_IP=$(curl -4fsS --max-time 8 https://api.ipify.org || hostname -I | awk '{print $1}')
[[ -n "$SERVER_IP" ]] || die "Could not determine public IPv4."
DOMAIN_IP=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1 {print $1}')
[[ "$DOMAIN_IP" == "$SERVER_IP" ]] || die "DNS for $DOMAIN must resolve directly to $SERVER_IP before installation (disable proxying during setup)."

APP_DIR=/opt/multi-x
[[ ! -e "$APP_DIR" ]] || die "$APP_DIR already exists; refusing to overwrite."
# The installer starts with umask 077 to protect secrets, but that umask must
# not make the application checkout or virtualenv inaccessible/non-executable.
# Use a normal software-tree umask while cloning and building the venv; restore
# the restrictive umask before creating credentials and private configuration.
umask 022
git clone --depth 1 --single-branch --branch "$INSTALL_REF" https://github.com/amiinnoriizade-lang/multi-x.git "$APP_DIR"
chmod 0755 "$APP_DIR"
cd "$APP_DIR"
getent group multix >/dev/null 2>&1 || groupadd --system multix
id multix >/dev/null 2>&1 || useradd --system --gid multix --no-create-home --shell /usr/sbin/nologin multix
getent group multix-openvpn >/dev/null 2>&1 || groupadd --system multix-openvpn
id multi-x-openvpn >/dev/null 2>&1 || useradd --system --gid multix-openvpn --no-create-home --shell /usr/sbin/nologin multi-x-openvpn
usermod -a -G multix-openvpn multix
install -d -o root -g multix -m 2770 /var/lib/multi-x
install -d -o root -g multix-openvpn -m 2770 /var/lib/multi-x-openvpn
install -d -o multix -g multix -m 2770 /var/lib/multi-x/receipts
install -d -o root -g root -m 0700 /etc/multi-x
install -d -o root -g root -m 0700 /etc/multi-x/wireguard
printf 'wireguard\ntun\n' > /etc/modules-load.d/multi-x-wireguard.conf
modprobe wireguard || die "WireGuard kernel module could not be loaded."
modprobe tun || die "TUN kernel module could not be loaded."
[[ -c /dev/net/tun ]] || die "/dev/net/tun is unavailable; OpenVPN cannot start."
install -d -o root -g multix -m 0750 /run/l2tp-online
install -m 0644 "$APP_DIR/systemd/multi-x.conf" /etc/tmpfiles.d/multi-x.conf
systemd-tmpfiles --create /etc/tmpfiles.d/multi-x.conf
python3 -m venv "$APP_DIR/.venv"
# Ensure the interpreter and scripts remain executable even on hosts whose
# filesystem/umask defaults interfere with venv's copied interpreter.
chmod 0755 "$APP_DIR/.venv" "$APP_DIR/.venv/bin"
chmod 0755 "$APP_DIR/.venv/bin/python" "$APP_DIR/.venv/bin/python3" "$APP_DIR/.venv/bin/python3.12" 2>/dev/null || true
"$APP_DIR/.venv/bin/python" -m pip install --upgrade pip
"$APP_DIR/.venv/bin/python" -m pip install -r requirements.txt
# Runtime services use the unprivileged multix account; make code and venv
# traversable/readable without exposing generated secrets (stored under /etc).
chmod -R a+rX "$APP_DIR"
umask 077

SESSION_SECRET=$(openssl rand -hex 48)
ADMIN_PASSWORD=$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-32)
cat > /etc/multi-x/multi-x.env <<EOF
MULTIX_SESSION_SECRET=$SESSION_SECRET
MULTIX_ADMIN_USER=$ADMIN_USER
MULTIX_ADMIN_PASSWORD=$ADMIN_PASSWORD
MULTIX_DB=/var/lib/multi-x/multix.sqlite3
MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3
MULTIX_CHAP_SECRETS=/etc/ppp/chap-secrets
MULTIX_ONLINE_DIR=/run/l2tp-online
MULTIX_RECEIPTS_DIR=/var/lib/multi-x/receipts
MULTIX_PUBLIC_URL=https://$DOMAIN
MULTIX_SERVER_LOCATION="$SERVER_LOCATION"
MULTIX_ZARINPAL_MERCHANT_ID=$ZARINPAL_MERCHANT_ID
MULTIX_ZARINPAL_SANDBOX=$ZARINPAL_SANDBOX
MULTIX_TELEGRAM_BOT_TOKEN=$BOT_TOKEN
MULTIX_TELEGRAM_ADMIN_IDS=$ADMIN_IDS
EOF
chmod 600 /etc/multi-x/multi-x.env
runuser -u multix -- env MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3 \
  "$APP_DIR/.venv/bin/python" -c 'import os, openvpn_engine; openvpn_engine.init_schema(os.environ["MULTIX_OPENVPN_DB"])'
chown multix:multix-openvpn /var/lib/multi-x-openvpn/openvpn.sqlite3
chmod 0660 /var/lib/multi-x-openvpn/openvpn.sqlite3

cat > /etc/ipsec.conf <<'EOF'
config setup
    uniqueids=no
conn L2TP-PSK
    keyexchange=ikev1
    type=transport
    authby=psk
    left=%defaultroute
    leftprotoport=17/1701
    right=%any
    rightprotoport=17/%any
    ike=aes256-sha1-modp2048,aes128-sha1-modp2048
    esp=aes256-sha1
    forceencaps=yes
    dpdaction=clear
    dpddelay=30s
    rekey=no
    auto=add
EOF
IPSEC_PSK_ESCAPED=$(escape_ipsec_psk "$IPSEC_PSK")
printf ': PSK "%s"\n' "$IPSEC_PSK_ESCAPED" > /etc/ipsec.secrets
unset IPSEC_PSK IPSEC_PSK_ESCAPED
chmod 600 /etc/ipsec.secrets

install -d -m 0755 /etc/xl2tpd
cat > /etc/xl2tpd/xl2tpd.conf <<'EOF'
[global]
port = 1701
[lns default]
ip range = 192.168.42.10-192.168.42.250
local ip = 192.168.42.1
require authentication = yes
name = l2tp-server
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
EOF
cat > /etc/ppp/options.xl2tpd <<'EOF'
ipcp-accept-local
ipcp-accept-remote
ms-dns 1.1.1.1
ms-dns 8.8.8.8
noccp
auth
refuse-pap
refuse-chap
refuse-eap
require-mschap-v2
require-mppe-128
name l2tp-server
mtu 1400
mru 1400
lock
proxyarp
connect-delay 5000
lcp-echo-interval 30
lcp-echo-failure 4
EOF
if [[ ! -e /etc/ppp/chap-secrets ]]; then
  printf '# MULTI-X managed L2TP users. Managed entries are added by the panel.\n' > /etc/ppp/chap-secrets
fi
chmod 600 /etc/ppp/chap-secrets
install -m 0750 scripts/multix-ppp-up /etc/ppp/ip-up.d/99-multix
install -m 0750 scripts/multix-ppp-down /etc/ppp/ip-down.d/99-multix
install -m 0755 scripts/multix-l2tp-diagnose /usr/local/sbin/multi-x-l2tp-diagnose

# OpenVPN certificate material and server configuration.
OPENVPN_DIR=/etc/multi-x/openvpn
install -d -o root -g multix-openvpn -m 0750 "$OPENVPN_DIR"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/ca.key"
openssl req -x509 -new -key "$OPENVPN_DIR/ca.key" -sha256 -days 3650 \
  -subj "/CN=MULTI-X OpenVPN CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$OPENVPN_DIR/ca.crt"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/server.key"
openssl req -new -key "$OPENVPN_DIR/server.key" -subj "/CN=$DOMAIN" -out "$OPENVPN_DIR/server.csr"
cat > "$OPENVPN_DIR/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$DOMAIN,IP:$SERVER_IP
EOF
openssl x509 -req -in "$OPENVPN_DIR/server.csr" -CA "$OPENVPN_DIR/ca.crt" \
  -CAkey "$OPENVPN_DIR/ca.key" -CAcreateserial -out "$OPENVPN_DIR/server.crt" \
  -days 3650 -sha256 -extfile "$OPENVPN_DIR/server.ext"
chown root:root "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
chmod 0600 "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
rm -f "$OPENVPN_DIR/server.csr" "$OPENVPN_DIR/server.ext" "$OPENVPN_DIR/ca.srl"
openvpn --genkey secret "$OPENVPN_DIR/ta.key"
chown root:multix-openvpn "$OPENVPN_DIR" "$OPENVPN_DIR"/*
chmod 0750 "$OPENVPN_DIR"
chmod 0640 "$OPENVPN_DIR/ca.crt" "$OPENVPN_DIR/server.crt" "$OPENVPN_DIR/ta.key"
cat > "$OPENVPN_DIR/server.conf" <<EOF
port 1194
proto tcp4-server
dev tun0
topology subnet
server 10.8.0.0 255.255.255.0
ifconfig-pool-persist /var/lib/multi-x-openvpn/ipp.txt 600
ca $OPENVPN_DIR/ca.crt
cert $OPENVPN_DIR/server.crt
key $OPENVPN_DIR/server.key
dh none
ecdh-curve prime256v1
tls-crypt $OPENVPN_DIR/ta.key
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
verify-client-cert none
# Keep the login username separate from the TLS Common Name: OpenVPN limits
# username-as-common-name to 64 characters; stock OpenVPN credential fields accept 127 bytes.
duplicate-cn
script-security 2
auth-user-pass-verify /opt/multi-x/scripts/multix-openvpn-auth via-file
client-connect /opt/multi-x/scripts/multix-openvpn-connect
client-disconnect /opt/multi-x/scripts/multix-openvpn-disconnect
max-clients 250
keepalive 10 60
persist-key
persist-tun
user multi-x-openvpn
group multix-openvpn
status /run/multi-x-openvpn/status.log 1
status-version 2
management /run/multi-x-openvpn/mgmt.sock unix
push "redirect-gateway def1"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.8.8"
verb 3
EOF
chown root:multix-openvpn "$OPENVPN_DIR/server.conf"
chmod 0640 "$OPENVPN_DIR/server.conf"
chown root:multix-openvpn scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
chmod 0750 scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
{
  cat <<EOF
client
dev tun
proto tcp4-client
remote $DOMAIN 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.2
auth SHA256
auth-user-pass
auth-nocache
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
verb 3
<ca>
EOF
  cat "$OPENVPN_DIR/ca.crt"
  printf '</ca>\n<tls-crypt>\n'
  cat "$OPENVPN_DIR/ta.key"
  printf '</tls-crypt>\n'
} > "$OPENVPN_DIR/client-template.ovpn"
chown root:multix-openvpn "$OPENVPN_DIR/client-template.ovpn"
chmod 0640 "$OPENVPN_DIR/client-template.ovpn"

cat > /etc/sysctl.d/90-multi-x.conf <<'EOF'
net.ipv4.ip_forward=1
EOF
sysctl --system

for rule in \
  "-p udp --dport 500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p udp --dport 4500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 1194 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 80 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 443 -m comment --comment MULTI-X -j ACCEPT"; do
  # shellcheck disable=SC2086
  iptables -C INPUT $rule 2>/dev/null || iptables -I INPUT 1 $rule
done
iptables -C INPUT -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
iptables -C FORWARD -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
netfilter-persistent save

install -m 0644 systemd/multi-x-wireguard@.service /etc/systemd/system/multi-x-wireguard@.service
install -m 0644 systemd/multi-x-wireguard-boot.service /etc/systemd/system/multi-x-wireguard-boot.service
install -m 0644 systemd/multi-x-engine.service /etc/systemd/system/multi-x-engine.service
install -m 0644 systemd/multi-x-web.service /etc/systemd/system/multi-x-web.service
install -m 0644 systemd/multi-x-accounting.service /etc/systemd/system/multi-x-accounting.service
install -m 0644 systemd/multi-x-openvpn.service /etc/systemd/system/multi-x-openvpn.service
install -m 0644 systemd/multi-x-openvpn-accounting.service /etc/systemd/system/multi-x-openvpn-accounting.service
install -m 0644 systemd/multi-x-bot.service /etc/systemd/system/multi-x-bot.service
cat > /etc/nginx/sites-available/multi-x <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    client_max_body_size 6m;
    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
ln -sfn /etc/nginx/sites-available/multi-x /etc/nginx/sites-enabled/multi-x
rm -f /etc/nginx/sites-enabled/default
nginx -t

systemctl daemon-reload
# Debian package post-install scripts may start these daemons before our
# configuration is written. Restart explicitly so the generated config loads.
systemctl enable strongswan-starter xl2tpd
systemctl restart strongswan-starter xl2tpd
systemctl enable --now multi-x-engine multi-x-accounting multi-x-web nginx multi-x-wireguard-boot
systemctl enable --now multi-x-openvpn
systemctl enable --now multi-x-openvpn-accounting
if [[ -n "$BOT_TOKEN" ]]; then systemctl enable --now multi-x-bot; fi

# Do not declare installation successful merely because systemd accepted the
# unit start request. Wait for the ASGI app behind nginx and fail with useful
# diagnostics instead of leaving the operator with a silent 502 page.
WEB_READY=0
for attempt in {1..30}; do
  if curl --silent --show-error --fail --max-time 3 \
      -H "Host: $DOMAIN" http://127.0.0.1:8765/ >/dev/null 2>&1; then
    WEB_READY=1
    break
  fi
  sleep 2
done
if [[ "$WEB_READY" != 1 ]]; then
  echo "[ERROR] MULTI-X web application did not become ready on 127.0.0.1:8765."
  echo "===== multi-x-web status ====="
  systemctl --no-pager --full status multi-x-web || true
  echo "===== multi-x-web journal ====="
  journalctl -u multi-x-web -n 100 --no-pager || true
  echo "===== multi-x-engine status ====="
  systemctl --no-pager --full status multi-x-engine || true
  echo "===== multi-x-engine journal ====="
  journalctl -u multi-x-engine -n 60 --no-pager || true
  die "Web health check failed; SSL setup was not attempted."
fi

certbot --nginx --non-interactive --agree-tos --redirect -m "$EMAIL" -d "$DOMAIN"
systemctl reload nginx

exec >/dev/tty 2>&1
echo
echo "================ MULTI-X INSTALL COMPLETE ================"
echo "Panel URL:       https://$DOMAIN/"
echo "Admin username:  $ADMIN_USER"
echo "Admin password:  $ADMIN_PASSWORD"
echo "Server IPv4:     $SERVER_IP"
echo "IPsec PSK:       configured (not displayed; keep the value you entered securely)"
echo "Online gateway:  $([[ -n "$ZARINPAL_MERCHANT_ID" ]] && echo "ZarinPal configured" || echo "disabled (no merchant ID)")"
echo "L2TP subnet:     192.168.42.0/24"
echo "Egress interface: $WAN_IF"
echo "Log file:        $LOG"
echo "L2TP diagnostics: sudo multi-x-l2tp-diagnose"
echo "Save the admin password and the IPsec PSK you entered securely. The PSK is never printed or written to the install log."
echo "==========================================================="

[[ "$SERVER_LOCATION" =~ $SERVER_LOCATION_RE ]] || die "Server location must use simple letters, numbers, spaces or , . _ -."
[[ -n "$ADMIN_USER" ]] || ADMIN_USER=admin
[[ "$ADMIN_USER" =~ ^[A-Za-z0-9_.-]{2,48}$ ]] || die "Invalid administrator username."
for port in 80 443; do
  ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$port$" && die "TCP port $port is already in use."
done
read -r -p "ZarinPal merchant ID (optional, Enter to disable online gateway): " ZARINPAL_MERCHANT_ID <&3
if [[ -n "$ZARINPAL_MERCHANT_ID" && ! "$ZARINPAL_MERCHANT_ID" =~ ^[A-Za-z0-9_-]{8,80}$ ]]; then die "Invalid ZarinPal merchant ID format."; fi
ZARINPAL_SANDBOX=0
if [[ -n "$ZARINPAL_MERCHANT_ID" ]]; then
  read -r -p "Use ZarinPal sandbox? [y/N]: " SANDBOX_ANSWER <&3
  [[ "$SANDBOX_ANSWER" =~ ^[Yy]$ ]] && ZARINPAL_SANDBOX=1
fi
read -r -p "Telegram bot token (optional, Enter to skip): " BOT_TOKEN <&3
if [[ -n "$BOT_TOKEN" && ! "$BOT_TOKEN" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ ]]; then die "Invalid Telegram bot token format."; fi
ADMIN_IDS=""
if [[ -n "$BOT_TOKEN" ]]; then
  read -r -p "Telegram numeric administrator IDs (comma-separated): " ADMIN_IDS <&3
  [[ "$ADMIN_IDS" =~ ^[0-9]+(,[0-9]+)*$ ]] || die "Valid numeric Telegram administrator IDs are required."
fi
read -r -s -p "L2TP/IPsec pre-shared key (IPsec PSK, any length; avoid line breaks): " IPSEC_PSK <&3
echo
[[ -n "$IPSEC_PSK" ]] || die "IPsec PSK cannot be empty."

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl git openssl nginx certbot python3-certbot-nginx python3 python3-venv python3-pip strongswan-starter libstrongswan-standard-plugins xl2tpd ppp openvpn wireguard-tools nftables iptables iptables-persistent

WAN_IF=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[[ -n "$WAN_IF" ]] || die "Could not detect the default IPv4 egress interface."
SERVER_IP=$(curl -4fsS --max-time 8 https://api.ipify.org || hostname -I | awk '{print $1}')
[[ -n "$SERVER_IP" ]] || die "Could not determine public IPv4."
DOMAIN_IP=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1 {print $1}')
[[ "$DOMAIN_IP" == "$SERVER_IP" ]] || die "DNS for $DOMAIN must resolve directly to $SERVER_IP before installation (disable proxying during setup)."

APP_DIR=/opt/multi-x
[[ ! -e "$APP_DIR" ]] || die "$APP_DIR already exists; refusing to overwrite."
# The installer starts with umask 077 to protect secrets, but that umask must
# not make the application checkout or virtualenv inaccessible/non-executable.
# Use a normal software-tree umask while cloning and building the venv; restore
# the restrictive umask before creating credentials and private configuration.
umask 022
git clone --depth 1 --single-branch --branch "$INSTALL_REF" https://github.com/amiinnoriizade-lang/multi-x.git "$APP_DIR"
chmod 0755 "$APP_DIR"
cd "$APP_DIR"
getent group multix >/dev/null 2>&1 || groupadd --system multix
id multix >/dev/null 2>&1 || useradd --system --gid multix --no-create-home --shell /usr/sbin/nologin multix
getent group multix-openvpn >/dev/null 2>&1 || groupadd --system multix-openvpn
id multi-x-openvpn >/dev/null 2>&1 || useradd --system --gid multix-openvpn --no-create-home --shell /usr/sbin/nologin multi-x-openvpn
usermod -a -G multix-openvpn multix
install -d -o root -g multix -m 2770 /var/lib/multi-x
install -d -o root -g multix-openvpn -m 2770 /var/lib/multi-x-openvpn
install -d -o multix -g multix -m 2770 /var/lib/multi-x/receipts
install -d -o root -g root -m 0700 /etc/multi-x
install -d -o root -g root -m 0700 /etc/multi-x/wireguard
printf 'wireguard\ntun\n' > /etc/modules-load.d/multi-x-wireguard.conf
modprobe wireguard || die "WireGuard kernel module could not be loaded."
modprobe tun || die "TUN kernel module could not be loaded."
[[ -c /dev/net/tun ]] || die "/dev/net/tun is unavailable; OpenVPN cannot start."
install -d -o root -g multix -m 0750 /run/l2tp-online
install -m 0644 "$APP_DIR/systemd/multi-x.conf" /etc/tmpfiles.d/multi-x.conf
systemd-tmpfiles --create /etc/tmpfiles.d/multi-x.conf
python3 -m venv "$APP_DIR/.venv"
# Ensure the interpreter and scripts remain executable even on hosts whose
# filesystem/umask defaults interfere with venv's copied interpreter.
chmod 0755 "$APP_DIR/.venv" "$APP_DIR/.venv/bin"
chmod 0755 "$APP_DIR/.venv/bin/python" "$APP_DIR/.venv/bin/python3" "$APP_DIR/.venv/bin/python3.12" 2>/dev/null || true
"$APP_DIR/.venv/bin/python" -m pip install --upgrade pip
"$APP_DIR/.venv/bin/python" -m pip install -r requirements.txt
# Runtime services use the unprivileged multix account; make code and venv
# traversable/readable without exposing generated secrets (stored under /etc).
chmod -R a+rX "$APP_DIR"
umask 077

SESSION_SECRET=$(openssl rand -hex 48)
ADMIN_PASSWORD=$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-32)
cat > /etc/multi-x/multi-x.env <<EOF
MULTIX_SESSION_SECRET=$SESSION_SECRET
MULTIX_ADMIN_USER=$ADMIN_USER
MULTIX_ADMIN_PASSWORD=$ADMIN_PASSWORD
MULTIX_DB=/var/lib/multi-x/multix.sqlite3
MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3
MULTIX_CHAP_SECRETS=/etc/ppp/chap-secrets
MULTIX_ONLINE_DIR=/run/l2tp-online
MULTIX_RECEIPTS_DIR=/var/lib/multi-x/receipts
MULTIX_PUBLIC_URL=https://$DOMAIN
MULTIX_SERVER_LOCATION="$SERVER_LOCATION"
MULTIX_ZARINPAL_MERCHANT_ID=$ZARINPAL_MERCHANT_ID
MULTIX_ZARINPAL_SANDBOX=$ZARINPAL_SANDBOX
MULTIX_TELEGRAM_BOT_TOKEN=$BOT_TOKEN
MULTIX_TELEGRAM_ADMIN_IDS=$ADMIN_IDS
EOF
chmod 600 /etc/multi-x/multi-x.env
runuser -u multix -- env MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3 \
  "$APP_DIR/.venv/bin/python" -c 'import os, openvpn_engine; openvpn_engine.init_schema(os.environ["MULTIX_OPENVPN_DB"])'
chown multix:multix-openvpn /var/lib/multi-x-openvpn/openvpn.sqlite3
chmod 0660 /var/lib/multi-x-openvpn/openvpn.sqlite3

cat > /etc/ipsec.conf <<'EOF'
config setup
    uniqueids=no
conn L2TP-PSK
    keyexchange=ikev1
    type=transport
    authby=psk
    left=%defaultroute
    leftprotoport=17/1701
    right=%any
    rightprotoport=17/%any
    ike=aes256-sha1-modp2048,aes128-sha1-modp2048
    esp=aes256-sha1
    forceencaps=yes
    dpdaction=clear
    dpddelay=30s
    rekey=no
    auto=add
EOF
IPSEC_PSK_ESCAPED=$(escape_ipsec_psk "$IPSEC_PSK")
printf ': PSK "%s"\n' "$IPSEC_PSK_ESCAPED" > /etc/ipsec.secrets
unset IPSEC_PSK IPSEC_PSK_ESCAPED
chmod 600 /etc/ipsec.secrets

install -d -m 0755 /etc/xl2tpd
cat > /etc/xl2tpd/xl2tpd.conf <<'EOF'
[global]
port = 1701
[lns default]
ip range = 192.168.42.10-192.168.42.250
local ip = 192.168.42.1
require authentication = yes
name = l2tp-server
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
EOF
cat > /etc/ppp/options.xl2tpd <<'EOF'
ipcp-accept-local
ipcp-accept-remote
ms-dns 1.1.1.1
ms-dns 8.8.8.8
noccp
auth
refuse-pap
refuse-chap
refuse-eap
require-mschap-v2
require-mppe-128
name l2tp-server
mtu 1400
mru 1400
lock
proxyarp
connect-delay 5000
lcp-echo-interval 30
lcp-echo-failure 4
EOF
if [[ ! -e /etc/ppp/chap-secrets ]]; then
  printf '# MULTI-X managed L2TP users. Managed entries are added by the panel.\n' > /etc/ppp/chap-secrets
fi
chmod 600 /etc/ppp/chap-secrets
install -m 0750 scripts/multix-ppp-up /etc/ppp/ip-up.d/99-multix
install -m 0750 scripts/multix-ppp-down /etc/ppp/ip-down.d/99-multix
install -m 0755 scripts/multix-l2tp-diagnose /usr/local/sbin/multi-x-l2tp-diagnose

# OpenVPN certificate material and server configuration.
OPENVPN_DIR=/etc/multi-x/openvpn
install -d -o root -g multix-openvpn -m 0750 "$OPENVPN_DIR"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/ca.key"
openssl req -x509 -new -key "$OPENVPN_DIR/ca.key" -sha256 -days 3650 \
  -subj "/CN=MULTI-X OpenVPN CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$OPENVPN_DIR/ca.crt"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/server.key"
openssl req -new -key "$OPENVPN_DIR/server.key" -subj "/CN=$DOMAIN" -out "$OPENVPN_DIR/server.csr"
cat > "$OPENVPN_DIR/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$DOMAIN,IP:$SERVER_IP
EOF
openssl x509 -req -in "$OPENVPN_DIR/server.csr" -CA "$OPENVPN_DIR/ca.crt" \
  -CAkey "$OPENVPN_DIR/ca.key" -CAcreateserial -out "$OPENVPN_DIR/server.crt" \
  -days 3650 -sha256 -extfile "$OPENVPN_DIR/server.ext"
chown root:root "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
chmod 0600 "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
rm -f "$OPENVPN_DIR/server.csr" "$OPENVPN_DIR/server.ext" "$OPENVPN_DIR/ca.srl"
openvpn --genkey secret "$OPENVPN_DIR/ta.key"
chown root:multix-openvpn "$OPENVPN_DIR" "$OPENVPN_DIR"/*
chmod 0750 "$OPENVPN_DIR"
chmod 0640 "$OPENVPN_DIR/ca.crt" "$OPENVPN_DIR/server.crt" "$OPENVPN_DIR/ta.key"
cat > "$OPENVPN_DIR/server.conf" <<EOF
port 1194
proto tcp4-server
dev tun0
topology subnet
server 10.8.0.0 255.255.255.0
ifconfig-pool-persist /var/lib/multi-x-openvpn/ipp.txt 600
ca $OPENVPN_DIR/ca.crt
cert $OPENVPN_DIR/server.crt
key $OPENVPN_DIR/server.key
dh none
ecdh-curve prime256v1
tls-crypt $OPENVPN_DIR/ta.key
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
verify-client-cert none
# Keep the login username separate from the TLS Common Name: OpenVPN limits
# username-as-common-name to 64 characters; stock OpenVPN credential fields accept 127 bytes.
duplicate-cn
script-security 2
auth-user-pass-verify /opt/multi-x/scripts/multix-openvpn-auth via-file
client-connect /opt/multi-x/scripts/multix-openvpn-connect
client-disconnect /opt/multi-x/scripts/multix-openvpn-disconnect
max-clients 250
keepalive 10 60
persist-key
persist-tun
user multi-x-openvpn
group multix-openvpn
status /run/multi-x-openvpn/status.log 1
status-version 2
management /run/multi-x-openvpn/mgmt.sock unix
push "redirect-gateway def1"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.8.8"
verb 3
EOF
chown root:multix-openvpn "$OPENVPN_DIR/server.conf"
chmod 0640 "$OPENVPN_DIR/server.conf"
chown root:multix-openvpn scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
chmod 0750 scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
{
  cat <<EOF
client
dev tun
proto tcp4-client
remote $DOMAIN 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.2
auth SHA256
auth-user-pass
auth-nocache
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
verb 3
<ca>
EOF
  cat "$OPENVPN_DIR/ca.crt"
  printf '</ca>\n<tls-crypt>\n'
  cat "$OPENVPN_DIR/ta.key"
  printf '</tls-crypt>\n'
} > "$OPENVPN_DIR/client-template.ovpn"
chown root:multix-openvpn "$OPENVPN_DIR/client-template.ovpn"
chmod 0640 "$OPENVPN_DIR/client-template.ovpn"

cat > /etc/sysctl.d/90-multi-x.conf <<'EOF'
net.ipv4.ip_forward=1
EOF
sysctl --system

for rule in \
  "-p udp --dport 500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p udp --dport 4500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 1194 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 80 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 443 -m comment --comment MULTI-X -j ACCEPT"; do
  # shellcheck disable=SC2086
  iptables -C INPUT $rule 2>/dev/null || iptables -I INPUT 1 $rule
done
iptables -C INPUT -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
iptables -C FORWARD -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
netfilter-persistent save

install -m 0644 systemd/multi-x-wireguard@.service /etc/systemd/system/multi-x-wireguard@.service
install -m 0644 systemd/multi-x-wireguard-boot.service /etc/systemd/system/multi-x-wireguard-boot.service
install -m 0644 systemd/multi-x-engine.service /etc/systemd/system/multi-x-engine.service
install -m 0644 systemd/multi-x-web.service /etc/systemd/system/multi-x-web.service
install -m 0644 systemd/multi-x-accounting.service /etc/systemd/system/multi-x-accounting.service
install -m 0644 systemd/multi-x-openvpn.service /etc/systemd/system/multi-x-openvpn.service
install -m 0644 systemd/multi-x-openvpn-accounting.service /etc/systemd/system/multi-x-openvpn-accounting.service
install -m 0644 systemd/multi-x-bot.service /etc/systemd/system/multi-x-bot.service
cat > /etc/nginx/sites-available/multi-x <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    client_max_body_size 6m;
    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
ln -sfn /etc/nginx/sites-available/multi-x /etc/nginx/sites-enabled/multi-x
rm -f /etc/nginx/sites-enabled/default
nginx -t

systemctl daemon-reload
# Debian package post-install scripts may start these daemons before our
# configuration is written. Restart explicitly so the generated config loads.
systemctl enable strongswan-starter xl2tpd
systemctl restart strongswan-starter xl2tpd
systemctl enable --now multi-x-engine multi-x-accounting multi-x-web nginx multi-x-wireguard-boot
systemctl enable --now multi-x-openvpn
systemctl enable --now multi-x-openvpn-accounting
if [[ -n "$BOT_TOKEN" ]]; then systemctl enable --now multi-x-bot; fi

# Do not declare installation successful merely because systemd accepted the
# unit start request. Wait for the ASGI app behind nginx and fail with useful
# diagnostics instead of leaving the operator with a silent 502 page.
WEB_READY=0
for attempt in {1..30}; do
  if curl --silent --show-error --fail --max-time 3 \
      -H "Host: $DOMAIN" http://127.0.0.1:8765/ >/dev/null 2>&1; then
    WEB_READY=1
    break
  fi
  sleep 2
done
if [[ "$WEB_READY" != 1 ]]; then
  echo "[ERROR] MULTI-X web application did not become ready on 127.0.0.1:8765."
  echo "===== multi-x-web status ====="
  systemctl --no-pager --full status multi-x-web || true
  echo "===== multi-x-web journal ====="
  journalctl -u multi-x-web -n 100 --no-pager || true
  echo "===== multi-x-engine status ====="
  systemctl --no-pager --full status multi-x-engine || true
  echo "===== multi-x-engine journal ====="
  journalctl -u multi-x-engine -n 60 --no-pager || true
  die "Web health check failed; SSL setup was not attempted."
fi

certbot --nginx --non-interactive --agree-tos --redirect -m "$EMAIL" -d "$DOMAIN"
systemctl reload nginx

exec >/dev/tty 2>&1
echo
echo "================ MULTI-X INSTALL COMPLETE ================"
echo "Panel URL:       https://$DOMAIN/"
echo "Admin username:  $ADMIN_USER"
echo "Admin password:  $ADMIN_PASSWORD"
echo "Server IPv4:     $SERVER_IP"
echo "IPsec PSK:       configured (not displayed; keep the value you entered securely)"
echo "Online gateway:  $([[ -n "$ZARINPAL_MERCHANT_ID" ]] && echo "ZarinPal configured" || echo "disabled (no merchant ID)")"
echo "L2TP subnet:     192.168.42.0/24"
echo "Egress interface: $WAN_IF"
echo "Log file:        $LOG"
echo "L2TP diagnostics: sudo multi-x-l2tp-diagnose"
echo "Save the admin password and the IPsec PSK you entered securely. The PSK is never printed or written to the install log."
echo "==========================================================="

[[ "$SERVER_LOCATION" =~ $SERVER_LOCATION_RE ]] || die "Server location must use simple letters, numbers, spaces or , . _ -."
[[ "$ADMIN_USER" =~ ^[A-Za-z0-9_.-]{2,48}$ ]] || die "Invalid administrator username."
for port in 80 443; do
  ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$port$" && die "TCP port $port is already in use."
done
read -r -p "ZarinPal merchant ID (optional, Enter to disable online gateway): " ZARINPAL_MERCHANT_ID <&3
if [[ -n "$ZARINPAL_MERCHANT_ID" && ! "$ZARINPAL_MERCHANT_ID" =~ ^[A-Za-z0-9_-]{8,80}$ ]]; then die "Invalid ZarinPal merchant ID format."; fi
ZARINPAL_SANDBOX=0
if [[ -n "$ZARINPAL_MERCHANT_ID" ]]; then
  read -r -p "Use ZarinPal sandbox? [y/N]: " SANDBOX_ANSWER <&3
  [[ "$SANDBOX_ANSWER" =~ ^[Yy]$ ]] && ZARINPAL_SANDBOX=1
fi
read -r -p "Telegram bot token (optional, Enter to skip): " BOT_TOKEN <&3
if [[ -n "$BOT_TOKEN" && ! "$BOT_TOKEN" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ ]]; then die "Invalid Telegram bot token format."; fi
ADMIN_IDS=""
if [[ -n "$BOT_TOKEN" ]]; then
  read -r -p "Telegram numeric administrator IDs (comma-separated): " ADMIN_IDS <&3
  [[ "$ADMIN_IDS" =~ ^[0-9]+(,[0-9]+)*$ ]] || die "Valid numeric Telegram administrator IDs are required."
fi
read -r -s -p "L2TP/IPsec pre-shared key (IPsec PSK, any length; avoid line breaks): " IPSEC_PSK <&3
echo
[[ -n "$IPSEC_PSK" ]] || die "IPsec PSK cannot be empty."

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl git openssl nginx certbot python3-certbot-nginx python3 python3-venv python3-pip strongswan-starter libstrongswan-standard-plugins xl2tpd ppp openvpn wireguard-tools nftables iptables iptables-persistent

WAN_IF=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[[ -n "$WAN_IF" ]] || die "Could not detect the default IPv4 egress interface."
SERVER_IP=$(curl -4fsS --max-time 8 https://api.ipify.org || hostname -I | awk '{print $1}')
[[ -n "$SERVER_IP" ]] || die "Could not determine public IPv4."
DOMAIN_IP=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1 {print $1}')
[[ "$DOMAIN_IP" == "$SERVER_IP" ]] || die "DNS for $DOMAIN must resolve directly to $SERVER_IP before installation (disable proxying during setup)."

APP_DIR=/opt/multi-x
[[ ! -e "$APP_DIR" ]] || die "$APP_DIR already exists; refusing to overwrite."
# The installer starts with umask 077 to protect secrets, but that umask must
# not make the application checkout or virtualenv inaccessible/non-executable.
# Use a normal software-tree umask while cloning and building the venv; restore
# the restrictive umask before creating credentials and private configuration.
umask 022
git clone --depth 1 --single-branch --branch "$INSTALL_REF" https://github.com/amiinnoriizade-lang/multi-x.git "$APP_DIR"
chmod 0755 "$APP_DIR"
cd "$APP_DIR"
getent group multix >/dev/null 2>&1 || groupadd --system multix
id multix >/dev/null 2>&1 || useradd --system --gid multix --no-create-home --shell /usr/sbin/nologin multix
getent group multix-openvpn >/dev/null 2>&1 || groupadd --system multix-openvpn
id multi-x-openvpn >/dev/null 2>&1 || useradd --system --gid multix-openvpn --no-create-home --shell /usr/sbin/nologin multi-x-openvpn
usermod -a -G multix-openvpn multix
install -d -o root -g multix -m 2770 /var/lib/multi-x
install -d -o root -g multix-openvpn -m 2770 /var/lib/multi-x-openvpn
install -d -o multix -g multix -m 2770 /var/lib/multi-x/receipts
install -d -o root -g root -m 0700 /etc/multi-x
install -d -o root -g root -m 0700 /etc/multi-x/wireguard
printf 'wireguard\ntun\n' > /etc/modules-load.d/multi-x-wireguard.conf
modprobe wireguard || die "WireGuard kernel module could not be loaded."
modprobe tun || die "TUN kernel module could not be loaded."
[[ -c /dev/net/tun ]] || die "/dev/net/tun is unavailable; OpenVPN cannot start."
install -d -o root -g multix -m 0750 /run/l2tp-online
install -m 0644 "$APP_DIR/systemd/multi-x.conf" /etc/tmpfiles.d/multi-x.conf
systemd-tmpfiles --create /etc/tmpfiles.d/multi-x.conf
python3 -m venv "$APP_DIR/.venv"
# Ensure the interpreter and scripts remain executable even on hosts whose
# filesystem/umask defaults interfere with venv's copied interpreter.
chmod 0755 "$APP_DIR/.venv" "$APP_DIR/.venv/bin"
chmod 0755 "$APP_DIR/.venv/bin/python" "$APP_DIR/.venv/bin/python3" "$APP_DIR/.venv/bin/python3.12" 2>/dev/null || true
"$APP_DIR/.venv/bin/python" -m pip install --upgrade pip
"$APP_DIR/.venv/bin/python" -m pip install -r requirements.txt
# Runtime services use the unprivileged multix account; make code and venv
# traversable/readable without exposing generated secrets (stored under /etc).
chmod -R a+rX "$APP_DIR"
umask 077

SESSION_SECRET=$(openssl rand -hex 48)
ADMIN_PASSWORD=$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-32)
cat > /etc/multi-x/multi-x.env <<EOF
MULTIX_SESSION_SECRET=$SESSION_SECRET
MULTIX_ADMIN_USER=$ADMIN_USER
MULTIX_ADMIN_PASSWORD=$ADMIN_PASSWORD
MULTIX_DB=/var/lib/multi-x/multix.sqlite3
MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3
MULTIX_CHAP_SECRETS=/etc/ppp/chap-secrets
MULTIX_ONLINE_DIR=/run/l2tp-online
MULTIX_RECEIPTS_DIR=/var/lib/multi-x/receipts
MULTIX_PUBLIC_URL=https://$DOMAIN
MULTIX_SERVER_LOCATION="$SERVER_LOCATION"
MULTIX_ZARINPAL_MERCHANT_ID=$ZARINPAL_MERCHANT_ID
MULTIX_ZARINPAL_SANDBOX=$ZARINPAL_SANDBOX
MULTIX_TELEGRAM_BOT_TOKEN=$BOT_TOKEN
MULTIX_TELEGRAM_ADMIN_IDS=$ADMIN_IDS
EOF
chmod 600 /etc/multi-x/multi-x.env
runuser -u multix -- env MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3 \
  "$APP_DIR/.venv/bin/python" -c 'import os, openvpn_engine; openvpn_engine.init_schema(os.environ["MULTIX_OPENVPN_DB"])'
chown multix:multix-openvpn /var/lib/multi-x-openvpn/openvpn.sqlite3
chmod 0660 /var/lib/multi-x-openvpn/openvpn.sqlite3

cat > /etc/ipsec.conf <<'EOF'
config setup
    uniqueids=no
conn L2TP-PSK
    keyexchange=ikev1
    type=transport
    authby=psk
    left=%defaultroute
    leftprotoport=17/1701
    right=%any
    rightprotoport=17/%any
    ike=aes256-sha1-modp2048,aes128-sha1-modp2048
    esp=aes256-sha1
    forceencaps=yes
    dpdaction=clear
    dpddelay=30s
    rekey=no
    auto=add
EOF
IPSEC_PSK_ESCAPED=$(escape_ipsec_psk "$IPSEC_PSK")
printf ': PSK "%s"\n' "$IPSEC_PSK_ESCAPED" > /etc/ipsec.secrets
unset IPSEC_PSK IPSEC_PSK_ESCAPED
chmod 600 /etc/ipsec.secrets

install -d -m 0755 /etc/xl2tpd
cat > /etc/xl2tpd/xl2tpd.conf <<'EOF'
[global]
port = 1701
[lns default]
ip range = 192.168.42.10-192.168.42.250
local ip = 192.168.42.1
require authentication = yes
name = l2tp-server
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
EOF
cat > /etc/ppp/options.xl2tpd <<'EOF'
ipcp-accept-local
ipcp-accept-remote
ms-dns 1.1.1.1
ms-dns 8.8.8.8
noccp
auth
refuse-pap
refuse-chap
refuse-eap
require-mschap-v2
require-mppe-128
name l2tp-server
mtu 1400
mru 1400
lock
proxyarp
connect-delay 5000
lcp-echo-interval 30
lcp-echo-failure 4
EOF
if [[ ! -e /etc/ppp/chap-secrets ]]; then
  printf '# MULTI-X managed L2TP users. Managed entries are added by the panel.\n' > /etc/ppp/chap-secrets
fi
chmod 600 /etc/ppp/chap-secrets
install -m 0750 scripts/multix-ppp-up /etc/ppp/ip-up.d/99-multix
install -m 0750 scripts/multix-ppp-down /etc/ppp/ip-down.d/99-multix
install -m 0755 scripts/multix-l2tp-diagnose /usr/local/sbin/multi-x-l2tp-diagnose

# OpenVPN certificate material and server configuration.
OPENVPN_DIR=/etc/multi-x/openvpn
install -d -o root -g multix-openvpn -m 0750 "$OPENVPN_DIR"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/ca.key"
openssl req -x509 -new -key "$OPENVPN_DIR/ca.key" -sha256 -days 3650 \
  -subj "/CN=MULTI-X OpenVPN CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$OPENVPN_DIR/ca.crt"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/server.key"
openssl req -new -key "$OPENVPN_DIR/server.key" -subj "/CN=$DOMAIN" -out "$OPENVPN_DIR/server.csr"
cat > "$OPENVPN_DIR/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$DOMAIN,IP:$SERVER_IP
EOF
openssl x509 -req -in "$OPENVPN_DIR/server.csr" -CA "$OPENVPN_DIR/ca.crt" \
  -CAkey "$OPENVPN_DIR/ca.key" -CAcreateserial -out "$OPENVPN_DIR/server.crt" \
  -days 3650 -sha256 -extfile "$OPENVPN_DIR/server.ext"
chown root:root "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
chmod 0600 "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
rm -f "$OPENVPN_DIR/server.csr" "$OPENVPN_DIR/server.ext" "$OPENVPN_DIR/ca.srl"
openvpn --genkey secret "$OPENVPN_DIR/ta.key"
chown root:multix-openvpn "$OPENVPN_DIR" "$OPENVPN_DIR"/*
chmod 0750 "$OPENVPN_DIR"
chmod 0640 "$OPENVPN_DIR/ca.crt" "$OPENVPN_DIR/server.crt" "$OPENVPN_DIR/ta.key"
cat > "$OPENVPN_DIR/server.conf" <<EOF
port 1194
proto tcp4-server
dev tun0
topology subnet
server 10.8.0.0 255.255.255.0
ifconfig-pool-persist /var/lib/multi-x-openvpn/ipp.txt 600
ca $OPENVPN_DIR/ca.crt
cert $OPENVPN_DIR/server.crt
key $OPENVPN_DIR/server.key
dh none
ecdh-curve prime256v1
tls-crypt $OPENVPN_DIR/ta.key
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
verify-client-cert none
# Keep the login username separate from the TLS Common Name: OpenVPN limits
# username-as-common-name to 64 characters; stock OpenVPN credential fields accept 127 bytes.
duplicate-cn
script-security 2
auth-user-pass-verify /opt/multi-x/scripts/multix-openvpn-auth via-file
client-connect /opt/multi-x/scripts/multix-openvpn-connect
client-disconnect /opt/multi-x/scripts/multix-openvpn-disconnect
max-clients 250
keepalive 10 60
persist-key
persist-tun
user multi-x-openvpn
group multix-openvpn
status /run/multi-x-openvpn/status.log 1
status-version 2
management /run/multi-x-openvpn/mgmt.sock unix
push "redirect-gateway def1"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.8.8"
verb 3
EOF
chown root:multix-openvpn "$OPENVPN_DIR/server.conf"
chmod 0640 "$OPENVPN_DIR/server.conf"
chown root:multix-openvpn scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
chmod 0750 scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
{
  cat <<EOF
client
dev tun
proto tcp4-client
remote $DOMAIN 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.2
auth SHA256
auth-user-pass
auth-nocache
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
verb 3
<ca>
EOF
  cat "$OPENVPN_DIR/ca.crt"
  printf '</ca>\n<tls-crypt>\n'
  cat "$OPENVPN_DIR/ta.key"
  printf '</tls-crypt>\n'
} > "$OPENVPN_DIR/client-template.ovpn"
chown root:multix-openvpn "$OPENVPN_DIR/client-template.ovpn"
chmod 0640 "$OPENVPN_DIR/client-template.ovpn"

cat > /etc/sysctl.d/90-multi-x.conf <<'EOF'
net.ipv4.ip_forward=1
EOF
sysctl --system

for rule in \
  "-p udp --dport 500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p udp --dport 4500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 1194 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 80 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 443 -m comment --comment MULTI-X -j ACCEPT"; do
  # shellcheck disable=SC2086
  iptables -C INPUT $rule 2>/dev/null || iptables -I INPUT 1 $rule
done
iptables -C INPUT -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
iptables -C FORWARD -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
netfilter-persistent save

install -m 0644 systemd/multi-x-wireguard@.service /etc/systemd/system/multi-x-wireguard@.service
install -m 0644 systemd/multi-x-wireguard-boot.service /etc/systemd/system/multi-x-wireguard-boot.service
install -m 0644 systemd/multi-x-engine.service /etc/systemd/system/multi-x-engine.service
install -m 0644 systemd/multi-x-web.service /etc/systemd/system/multi-x-web.service
install -m 0644 systemd/multi-x-accounting.service /etc/systemd/system/multi-x-accounting.service
install -m 0644 systemd/multi-x-openvpn.service /etc/systemd/system/multi-x-openvpn.service
install -m 0644 systemd/multi-x-openvpn-accounting.service /etc/systemd/system/multi-x-openvpn-accounting.service
install -m 0644 systemd/multi-x-bot.service /etc/systemd/system/multi-x-bot.service
cat > /etc/nginx/sites-available/multi-x <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    client_max_body_size 6m;
    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
ln -sfn /etc/nginx/sites-available/multi-x /etc/nginx/sites-enabled/multi-x
rm -f /etc/nginx/sites-enabled/default
nginx -t

systemctl daemon-reload
# Debian package post-install scripts may start these daemons before our
# configuration is written. Restart explicitly so the generated config loads.
systemctl enable strongswan-starter xl2tpd
systemctl restart strongswan-starter xl2tpd
systemctl enable --now multi-x-engine multi-x-accounting multi-x-web nginx multi-x-wireguard-boot
systemctl enable --now multi-x-openvpn
systemctl enable --now multi-x-openvpn-accounting
if [[ -n "$BOT_TOKEN" ]]; then systemctl enable --now multi-x-bot; fi

# Do not declare installation successful merely because systemd accepted the
# unit start request. Wait for the ASGI app behind nginx and fail with useful
# diagnostics instead of leaving the operator with a silent 502 page.
WEB_READY=0
for attempt in {1..30}; do
  if curl --silent --show-error --fail --max-time 3 \
      -H "Host: $DOMAIN" http://127.0.0.1:8765/ >/dev/null 2>&1; then
    WEB_READY=1
    break
  fi
  sleep 2
done
if [[ "$WEB_READY" != 1 ]]; then
  echo "[ERROR] MULTI-X web application did not become ready on 127.0.0.1:8765."
  echo "===== multi-x-web status ====="
  systemctl --no-pager --full status multi-x-web || true
  echo "===== multi-x-web journal ====="
  journalctl -u multi-x-web -n 100 --no-pager || true
  echo "===== multi-x-engine status ====="
  systemctl --no-pager --full status multi-x-engine || true
  echo "===== multi-x-engine journal ====="
  journalctl -u multi-x-engine -n 60 --no-pager || true
  die "Web health check failed; SSL setup was not attempted."
fi

certbot --nginx --non-interactive --agree-tos --redirect -m "$EMAIL" -d "$DOMAIN"
systemctl reload nginx

exec >/dev/tty 2>&1
echo
echo "================ MULTI-X INSTALL COMPLETE ================"
echo "Panel URL:       https://$DOMAIN/"
echo "Admin username:  $ADMIN_USER"
echo "Admin password:  $ADMIN_PASSWORD"
echo "Server IPv4:     $SERVER_IP"
echo "IPsec PSK:       configured (not displayed; keep the value you entered securely)"
echo "Online gateway:  $([[ -n "$ZARINPAL_MERCHANT_ID" ]] && echo "ZarinPal configured" || echo "disabled (no merchant ID)")"
echo "L2TP subnet:     192.168.42.0/24"
echo "Egress interface: $WAN_IF"
echo "Log file:        $LOG"
echo "L2TP diagnostics: sudo multi-x-l2tp-diagnose"
echo "Save the admin password and the IPsec PSK you entered securely. The PSK is never printed or written to the install log."
echo "==========================================================="

[[ "$SERVER_LOCATION" =~ $SERVER_LOCATION_RE ]] || die "Server location must use simple letters, numbers, spaces or , . _ -."
[[ -n "$ADMIN_USER" ]] || ADMIN_USER=admin
[[ "$ADMIN_USER" =~ ^[A-Za-z0-9_.-]{2,48}$ ]] || die "Invalid administrator username."
for port in 80 443; do
  ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$port$" && die "TCP port $port is already in use."
done
read -r -p "ZarinPal merchant ID (optional, Enter to disable online gateway): " ZARINPAL_MERCHANT_ID <&3
if [[ -n "$ZARINPAL_MERCHANT_ID" && ! "$ZARINPAL_MERCHANT_ID" =~ ^[A-Za-z0-9_-]{8,80}$ ]]; then die "Invalid ZarinPal merchant ID format."; fi
ZARINPAL_SANDBOX=0
if [[ -n "$ZARINPAL_MERCHANT_ID" ]]; then
  read -r -p "Use ZarinPal sandbox? [y/N]: " SANDBOX_ANSWER <&3
  [[ "$SANDBOX_ANSWER" =~ ^[Yy]$ ]] && ZARINPAL_SANDBOX=1
fi
read -r -p "Telegram bot token (optional, Enter to skip): " BOT_TOKEN <&3
if [[ -n "$BOT_TOKEN" && ! "$BOT_TOKEN" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ ]]; then die "Invalid Telegram bot token format."; fi
ADMIN_IDS=""
if [[ -n "$BOT_TOKEN" ]]; then
  read -r -p "Telegram numeric administrator IDs (comma-separated): " ADMIN_IDS <&3
  [[ "$ADMIN_IDS" =~ ^[0-9]+(,[0-9]+)*$ ]] || die "Valid numeric Telegram administrator IDs are required."
fi
read -r -s -p "L2TP/IPsec pre-shared key (IPsec PSK, any length; avoid line breaks): " IPSEC_PSK <&3
echo
[[ -n "$IPSEC_PSK" ]] || die "IPsec PSK cannot be empty."

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl git openssl nginx certbot python3-certbot-nginx python3 python3-venv python3-pip strongswan-starter libstrongswan-standard-plugins xl2tpd ppp openvpn wireguard-tools nftables iptables iptables-persistent

WAN_IF=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[[ -n "$WAN_IF" ]] || die "Could not detect the default IPv4 egress interface."
SERVER_IP=$(curl -4fsS --max-time 8 https://api.ipify.org || hostname -I | awk '{print $1}')
[[ -n "$SERVER_IP" ]] || die "Could not determine public IPv4."
DOMAIN_IP=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1 {print $1}')
[[ "$DOMAIN_IP" == "$SERVER_IP" ]] || die "DNS for $DOMAIN must resolve directly to $SERVER_IP before installation (disable proxying during setup)."

APP_DIR=/opt/multi-x
[[ ! -e "$APP_DIR" ]] || die "$APP_DIR already exists; refusing to overwrite."
# The installer starts with umask 077 to protect secrets, but that umask must
# not make the application checkout or virtualenv inaccessible/non-executable.
# Use a normal software-tree umask while cloning and building the venv; restore
# the restrictive umask before creating credentials and private configuration.
umask 022
git clone --depth 1 --single-branch --branch "$INSTALL_REF" https://github.com/amiinnoriizade-lang/multi-x.git "$APP_DIR"
chmod 0755 "$APP_DIR"
cd "$APP_DIR"
getent group multix >/dev/null 2>&1 || groupadd --system multix
id multix >/dev/null 2>&1 || useradd --system --gid multix --no-create-home --shell /usr/sbin/nologin multix
getent group multix-openvpn >/dev/null 2>&1 || groupadd --system multix-openvpn
id multi-x-openvpn >/dev/null 2>&1 || useradd --system --gid multix-openvpn --no-create-home --shell /usr/sbin/nologin multi-x-openvpn
usermod -a -G multix-openvpn multix
install -d -o root -g multix -m 2770 /var/lib/multi-x
install -d -o root -g multix-openvpn -m 2770 /var/lib/multi-x-openvpn
install -d -o multix -g multix -m 2770 /var/lib/multi-x/receipts
install -d -o root -g root -m 0700 /etc/multi-x
install -d -o root -g root -m 0700 /etc/multi-x/wireguard
printf 'wireguard\ntun\n' > /etc/modules-load.d/multi-x-wireguard.conf
modprobe wireguard || die "WireGuard kernel module could not be loaded."
modprobe tun || die "TUN kernel module could not be loaded."
[[ -c /dev/net/tun ]] || die "/dev/net/tun is unavailable; OpenVPN cannot start."
install -d -o root -g multix -m 0750 /run/l2tp-online
install -m 0644 "$APP_DIR/systemd/multi-x.conf" /etc/tmpfiles.d/multi-x.conf
systemd-tmpfiles --create /etc/tmpfiles.d/multi-x.conf
python3 -m venv "$APP_DIR/.venv"
# Ensure the interpreter and scripts remain executable even on hosts whose
# filesystem/umask defaults interfere with venv's copied interpreter.
chmod 0755 "$APP_DIR/.venv" "$APP_DIR/.venv/bin"
chmod 0755 "$APP_DIR/.venv/bin/python" "$APP_DIR/.venv/bin/python3" "$APP_DIR/.venv/bin/python3.12" 2>/dev/null || true
"$APP_DIR/.venv/bin/python" -m pip install --upgrade pip
"$APP_DIR/.venv/bin/python" -m pip install -r requirements.txt
# Runtime services use the unprivileged multix account; make code and venv
# traversable/readable without exposing generated secrets (stored under /etc).
chmod -R a+rX "$APP_DIR"
umask 077

SESSION_SECRET=$(openssl rand -hex 48)
ADMIN_PASSWORD=$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-32)
cat > /etc/multi-x/multi-x.env <<EOF
MULTIX_SESSION_SECRET=$SESSION_SECRET
MULTIX_ADMIN_USER=$ADMIN_USER
MULTIX_ADMIN_PASSWORD=$ADMIN_PASSWORD
MULTIX_DB=/var/lib/multi-x/multix.sqlite3
MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3
MULTIX_CHAP_SECRETS=/etc/ppp/chap-secrets
MULTIX_ONLINE_DIR=/run/l2tp-online
MULTIX_RECEIPTS_DIR=/var/lib/multi-x/receipts
MULTIX_PUBLIC_URL=https://$DOMAIN
MULTIX_SERVER_LOCATION="$SERVER_LOCATION"
MULTIX_ZARINPAL_MERCHANT_ID=$ZARINPAL_MERCHANT_ID
MULTIX_ZARINPAL_SANDBOX=$ZARINPAL_SANDBOX
MULTIX_TELEGRAM_BOT_TOKEN=$BOT_TOKEN
MULTIX_TELEGRAM_ADMIN_IDS=$ADMIN_IDS
EOF
chmod 600 /etc/multi-x/multi-x.env
runuser -u multix -- env MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3 \
  "$APP_DIR/.venv/bin/python" -c 'import os, openvpn_engine; openvpn_engine.init_schema(os.environ["MULTIX_OPENVPN_DB"])'
chown multix:multix-openvpn /var/lib/multi-x-openvpn/openvpn.sqlite3
chmod 0660 /var/lib/multi-x-openvpn/openvpn.sqlite3

cat > /etc/ipsec.conf <<'EOF'
config setup
    uniqueids=no
conn L2TP-PSK
    keyexchange=ikev1
    type=transport
    authby=psk
    left=%defaultroute
    leftprotoport=17/1701
    right=%any
    rightprotoport=17/%any
    ike=aes256-sha1-modp2048,aes128-sha1-modp2048
    esp=aes256-sha1
    forceencaps=yes
    dpdaction=clear
    dpddelay=30s
    rekey=no
    auto=add
EOF
IPSEC_PSK_ESCAPED=$(escape_ipsec_psk "$IPSEC_PSK")
printf ': PSK "%s"\n' "$IPSEC_PSK_ESCAPED" > /etc/ipsec.secrets
unset IPSEC_PSK IPSEC_PSK_ESCAPED
chmod 600 /etc/ipsec.secrets

install -d -m 0755 /etc/xl2tpd
cat > /etc/xl2tpd/xl2tpd.conf <<'EOF'
[global]
port = 1701
[lns default]
ip range = 192.168.42.10-192.168.42.250
local ip = 192.168.42.1
require authentication = yes
name = l2tp-server
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
EOF
cat > /etc/ppp/options.xl2tpd <<'EOF'
ipcp-accept-local
ipcp-accept-remote
ms-dns 1.1.1.1
ms-dns 8.8.8.8
noccp
auth
refuse-pap
refuse-chap
refuse-eap
require-mschap-v2
require-mppe-128
name l2tp-server
mtu 1400
mru 1400
lock
proxyarp
connect-delay 5000
lcp-echo-interval 30
lcp-echo-failure 4
EOF
if [[ ! -e /etc/ppp/chap-secrets ]]; then
  printf '# MULTI-X managed L2TP users. Managed entries are added by the panel.\n' > /etc/ppp/chap-secrets
fi
chmod 600 /etc/ppp/chap-secrets
install -m 0750 scripts/multix-ppp-up /etc/ppp/ip-up.d/99-multix
install -m 0750 scripts/multix-ppp-down /etc/ppp/ip-down.d/99-multix
install -m 0755 scripts/multix-l2tp-diagnose /usr/local/sbin/multi-x-l2tp-diagnose

# OpenVPN certificate material and server configuration.
OPENVPN_DIR=/etc/multi-x/openvpn
install -d -o root -g multix-openvpn -m 0750 "$OPENVPN_DIR"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/ca.key"
openssl req -x509 -new -key "$OPENVPN_DIR/ca.key" -sha256 -days 3650 \
  -subj "/CN=MULTI-X OpenVPN CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$OPENVPN_DIR/ca.crt"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/server.key"
openssl req -new -key "$OPENVPN_DIR/server.key" -subj "/CN=$DOMAIN" -out "$OPENVPN_DIR/server.csr"
cat > "$OPENVPN_DIR/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$DOMAIN,IP:$SERVER_IP
EOF
openssl x509 -req -in "$OPENVPN_DIR/server.csr" -CA "$OPENVPN_DIR/ca.crt" \
  -CAkey "$OPENVPN_DIR/ca.key" -CAcreateserial -out "$OPENVPN_DIR/server.crt" \
  -days 3650 -sha256 -extfile "$OPENVPN_DIR/server.ext"
chown root:root "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
chmod 0600 "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
rm -f "$OPENVPN_DIR/server.csr" "$OPENVPN_DIR/server.ext" "$OPENVPN_DIR/ca.srl"
openvpn --genkey secret "$OPENVPN_DIR/ta.key"
chown root:multix-openvpn "$OPENVPN_DIR" "$OPENVPN_DIR"/*
chmod 0750 "$OPENVPN_DIR"
chmod 0640 "$OPENVPN_DIR/ca.crt" "$OPENVPN_DIR/server.crt" "$OPENVPN_DIR/ta.key"
cat > "$OPENVPN_DIR/server.conf" <<EOF
port 1194
proto tcp4-server
dev tun0
topology subnet
server 10.8.0.0 255.255.255.0
ifconfig-pool-persist /var/lib/multi-x-openvpn/ipp.txt 600
ca $OPENVPN_DIR/ca.crt
cert $OPENVPN_DIR/server.crt
key $OPENVPN_DIR/server.key
dh none
ecdh-curve prime256v1
tls-crypt $OPENVPN_DIR/ta.key
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
verify-client-cert none
# Keep the login username separate from the TLS Common Name: OpenVPN limits
# username-as-common-name to 64 characters; stock OpenVPN credential fields accept 127 bytes.
duplicate-cn
script-security 2
auth-user-pass-verify /opt/multi-x/scripts/multix-openvpn-auth via-file
client-connect /opt/multi-x/scripts/multix-openvpn-connect
client-disconnect /opt/multi-x/scripts/multix-openvpn-disconnect
max-clients 250
keepalive 10 60
persist-key
persist-tun
user multi-x-openvpn
group multix-openvpn
status /run/multi-x-openvpn/status.log 1
status-version 2
management /run/multi-x-openvpn/mgmt.sock unix
push "redirect-gateway def1"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.8.8"
verb 3
EOF
chown root:multix-openvpn "$OPENVPN_DIR/server.conf"
chmod 0640 "$OPENVPN_DIR/server.conf"
chown root:multix-openvpn scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
chmod 0750 scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
{
  cat <<EOF
client
dev tun
proto tcp4-client
remote $DOMAIN 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.2
auth SHA256
auth-user-pass
auth-nocache
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
verb 3
<ca>
EOF
  cat "$OPENVPN_DIR/ca.crt"
  printf '</ca>\n<tls-crypt>\n'
  cat "$OPENVPN_DIR/ta.key"
  printf '</tls-crypt>\n'
} > "$OPENVPN_DIR/client-template.ovpn"
chown root:multix-openvpn "$OPENVPN_DIR/client-template.ovpn"
chmod 0640 "$OPENVPN_DIR/client-template.ovpn"

cat > /etc/sysctl.d/90-multi-x.conf <<'EOF'
net.ipv4.ip_forward=1
EOF
sysctl --system

for rule in \
  "-p udp --dport 500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p udp --dport 4500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 1194 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 80 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 443 -m comment --comment MULTI-X -j ACCEPT"; do
  # shellcheck disable=SC2086
  iptables -C INPUT $rule 2>/dev/null || iptables -I INPUT 1 $rule
done
iptables -C INPUT -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
iptables -C FORWARD -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
netfilter-persistent save

install -m 0644 systemd/multi-x-wireguard@.service /etc/systemd/system/multi-x-wireguard@.service
install -m 0644 systemd/multi-x-wireguard-boot.service /etc/systemd/system/multi-x-wireguard-boot.service
install -m 0644 systemd/multi-x-engine.service /etc/systemd/system/multi-x-engine.service
install -m 0644 systemd/multi-x-web.service /etc/systemd/system/multi-x-web.service
install -m 0644 systemd/multi-x-accounting.service /etc/systemd/system/multi-x-accounting.service
install -m 0644 systemd/multi-x-openvpn.service /etc/systemd/system/multi-x-openvpn.service
install -m 0644 systemd/multi-x-openvpn-accounting.service /etc/systemd/system/multi-x-openvpn-accounting.service
install -m 0644 systemd/multi-x-bot.service /etc/systemd/system/multi-x-bot.service
cat > /etc/nginx/sites-available/multi-x <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    client_max_body_size 6m;
    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
ln -sfn /etc/nginx/sites-available/multi-x /etc/nginx/sites-enabled/multi-x
rm -f /etc/nginx/sites-enabled/default
nginx -t

systemctl daemon-reload
# Debian package post-install scripts may start these daemons before our
# configuration is written. Restart explicitly so the generated config loads.
systemctl enable strongswan-starter xl2tpd
systemctl restart strongswan-starter xl2tpd
systemctl enable --now multi-x-engine multi-x-accounting multi-x-web nginx multi-x-wireguard-boot
systemctl enable --now multi-x-openvpn
systemctl enable --now multi-x-openvpn-accounting
if [[ -n "$BOT_TOKEN" ]]; then systemctl enable --now multi-x-bot; fi

# Do not declare installation successful merely because systemd accepted the
# unit start request. Wait for the ASGI app behind nginx and fail with useful
# diagnostics instead of leaving the operator with a silent 502 page.
WEB_READY=0
for attempt in {1..30}; do
  if curl --silent --show-error --fail --max-time 3 \
      -H "Host: $DOMAIN" http://127.0.0.1:8765/ >/dev/null 2>&1; then
    WEB_READY=1
    break
  fi
  sleep 2
done
if [[ "$WEB_READY" != 1 ]]; then
  echo "[ERROR] MULTI-X web application did not become ready on 127.0.0.1:8765."
  echo "===== multi-x-web status ====="
  systemctl --no-pager --full status multi-x-web || true
  echo "===== multi-x-web journal ====="
  journalctl -u multi-x-web -n 100 --no-pager || true
  echo "===== multi-x-engine status ====="
  systemctl --no-pager --full status multi-x-engine || true
  echo "===== multi-x-engine journal ====="
  journalctl -u multi-x-engine -n 60 --no-pager || true
  die "Web health check failed; SSL setup was not attempted."
fi

certbot --nginx --non-interactive --agree-tos --redirect -m "$EMAIL" -d "$DOMAIN"
systemctl reload nginx

exec >/dev/tty 2>&1
echo
echo "================ MULTI-X INSTALL COMPLETE ================"
echo "Panel URL:       https://$DOMAIN/"
echo "Admin username:  $ADMIN_USER"
echo "Admin password:  $ADMIN_PASSWORD"
echo "Server IPv4:     $SERVER_IP"
echo "IPsec PSK:       configured (not displayed; keep the value you entered securely)"
echo "Online gateway:  $([[ -n "$ZARINPAL_MERCHANT_ID" ]] && echo "ZarinPal configured" || echo "disabled (no merchant ID)")"
echo "L2TP subnet:     192.168.42.0/24"
echo "Egress interface: $WAN_IF"
echo "Log file:        $LOG"
echo "L2TP diagnostics: sudo multi-x-l2tp-diagnose"
echo "Save the admin password and the IPsec PSK you entered securely. The PSK is never printed or written to the install log."
echo "==========================================================="

[[ "$SERVER_LOCATION" =~ $SERVER_LOCATION_RE ]] || die "Server location must use simple letters, numbers, spaces or , . _ -."
[[ -n "$ADMIN_USER" ]] || ADMIN_USER=admin
[[ "$ADMIN_USER" =~ ^[A-Za-z0-9_.-]{2,48}$ ]] || die "Invalid administrator username."
for port in 80 443; do
  ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$port$" && die "TCP port $port is already in use."
done
read -r -p "ZarinPal merchant ID (optional, Enter to disable online gateway): " ZARINPAL_MERCHANT_ID <&3
if [[ -n "$ZARINPAL_MERCHANT_ID" && ! "$ZARINPAL_MERCHANT_ID" =~ ^[A-Za-z0-9_-]{8,80}$ ]]; then die "Invalid ZarinPal merchant ID format."; fi
ZARINPAL_SANDBOX=0
if [[ -n "$ZARINPAL_MERCHANT_ID" ]]; then
  read -r -p "Use ZarinPal sandbox? [y/N]: " SANDBOX_ANSWER <&3
  [[ "$SANDBOX_ANSWER" =~ ^[Yy]$ ]] && ZARINPAL_SANDBOX=1
fi
read -r -p "Telegram bot token (optional, Enter to skip): " BOT_TOKEN <&3
if [[ -n "$BOT_TOKEN" && ! "$BOT_TOKEN" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ ]]; then die "Invalid Telegram bot token format."; fi
ADMIN_IDS=""
if [[ -n "$BOT_TOKEN" ]]; then
  read -r -p "Telegram numeric administrator IDs (comma-separated): " ADMIN_IDS <&3
  [[ "$ADMIN_IDS" =~ ^[0-9]+(,[0-9]+)*$ ]] || die "Valid numeric Telegram administrator IDs are required."
fi
read -r -s -p "L2TP/IPsec pre-shared key (IPsec PSK, any length; avoid line breaks): " IPSEC_PSK <&3
echo
[[ -n "$IPSEC_PSK" ]] || die "IPsec PSK cannot be empty."

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl git openssl nginx certbot python3-certbot-nginx python3 python3-venv python3-pip strongswan-starter libstrongswan-standard-plugins xl2tpd ppp openvpn wireguard-tools nftables iptables iptables-persistent

WAN_IF=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[[ -n "$WAN_IF" ]] || die "Could not detect the default IPv4 egress interface."
SERVER_IP=$(curl -4fsS --max-time 8 https://api.ipify.org || hostname -I | awk '{print $1}')
[[ -n "$SERVER_IP" ]] || die "Could not determine public IPv4."
DOMAIN_IP=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1 {print $1}')
[[ "$DOMAIN_IP" == "$SERVER_IP" ]] || die "DNS for $DOMAIN must resolve directly to $SERVER_IP before installation (disable proxying during setup)."

APP_DIR=/opt/multi-x
[[ ! -e "$APP_DIR" ]] || die "$APP_DIR already exists; refusing to overwrite."
# The installer starts with umask 077 to protect secrets, but that umask must
# not make the application checkout or virtualenv inaccessible/non-executable.
# Use a normal software-tree umask while cloning and building the venv; restore
# the restrictive umask before creating credentials and private configuration.
umask 022
git clone --depth 1 --single-branch --branch "$INSTALL_REF" https://github.com/amiinnoriizade-lang/multi-x.git "$APP_DIR"
chmod 0755 "$APP_DIR"
cd "$APP_DIR"
getent group multix >/dev/null 2>&1 || groupadd --system multix
id multix >/dev/null 2>&1 || useradd --system --gid multix --no-create-home --shell /usr/sbin/nologin multix
getent group multix-openvpn >/dev/null 2>&1 || groupadd --system multix-openvpn
id multi-x-openvpn >/dev/null 2>&1 || useradd --system --gid multix-openvpn --no-create-home --shell /usr/sbin/nologin multi-x-openvpn
usermod -a -G multix-openvpn multix
install -d -o root -g multix -m 2770 /var/lib/multi-x
install -d -o root -g multix-openvpn -m 2770 /var/lib/multi-x-openvpn
install -d -o multix -g multix -m 2770 /var/lib/multi-x/receipts
install -d -o root -g root -m 0700 /etc/multi-x
install -d -o root -g root -m 0700 /etc/multi-x/wireguard
printf 'wireguard\ntun\n' > /etc/modules-load.d/multi-x-wireguard.conf
modprobe wireguard || die "WireGuard kernel module could not be loaded."
modprobe tun || die "TUN kernel module could not be loaded."
[[ -c /dev/net/tun ]] || die "/dev/net/tun is unavailable; OpenVPN cannot start."
install -d -o root -g multix -m 0750 /run/l2tp-online
install -m 0644 "$APP_DIR/systemd/multi-x.conf" /etc/tmpfiles.d/multi-x.conf
systemd-tmpfiles --create /etc/tmpfiles.d/multi-x.conf
python3 -m venv "$APP_DIR/.venv"
# Ensure the interpreter and scripts remain executable even on hosts whose
# filesystem/umask defaults interfere with venv's copied interpreter.
chmod 0755 "$APP_DIR/.venv" "$APP_DIR/.venv/bin"
chmod 0755 "$APP_DIR/.venv/bin/python" "$APP_DIR/.venv/bin/python3" "$APP_DIR/.venv/bin/python3.12" 2>/dev/null || true
"$APP_DIR/.venv/bin/python" -m pip install --upgrade pip
"$APP_DIR/.venv/bin/python" -m pip install -r requirements.txt
# Runtime services use the unprivileged multix account; make code and venv
# traversable/readable without exposing generated secrets (stored under /etc).
chmod -R a+rX "$APP_DIR"
umask 077

SESSION_SECRET=$(openssl rand -hex 48)
ADMIN_PASSWORD=$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-32)
cat > /etc/multi-x/multi-x.env <<EOF
MULTIX_SESSION_SECRET=$SESSION_SECRET
MULTIX_ADMIN_USER=$ADMIN_USER
MULTIX_ADMIN_PASSWORD=$ADMIN_PASSWORD
MULTIX_DB=/var/lib/multi-x/multix.sqlite3
MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3
MULTIX_CHAP_SECRETS=/etc/ppp/chap-secrets
MULTIX_ONLINE_DIR=/run/l2tp-online
MULTIX_RECEIPTS_DIR=/var/lib/multi-x/receipts
MULTIX_PUBLIC_URL=https://$DOMAIN
MULTIX_SERVER_LOCATION="$SERVER_LOCATION"
MULTIX_ZARINPAL_MERCHANT_ID=$ZARINPAL_MERCHANT_ID
MULTIX_ZARINPAL_SANDBOX=$ZARINPAL_SANDBOX
MULTIX_TELEGRAM_BOT_TOKEN=$BOT_TOKEN
MULTIX_TELEGRAM_ADMIN_IDS=$ADMIN_IDS
EOF
chmod 600 /etc/multi-x/multi-x.env
runuser -u multix -- env MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3 \
  "$APP_DIR/.venv/bin/python" -c 'import os, openvpn_engine; openvpn_engine.init_schema(os.environ["MULTIX_OPENVPN_DB"])'
chown multix:multix-openvpn /var/lib/multi-x-openvpn/openvpn.sqlite3
chmod 0660 /var/lib/multi-x-openvpn/openvpn.sqlite3

cat > /etc/ipsec.conf <<'EOF'
config setup
    uniqueids=no
conn L2TP-PSK
    keyexchange=ikev1
    type=transport
    authby=psk
    left=%defaultroute
    leftprotoport=17/1701
    right=%any
    rightprotoport=17/%any
    ike=aes256-sha1-modp2048,aes128-sha1-modp2048
    esp=aes256-sha1
    forceencaps=yes
    dpdaction=clear
    dpddelay=30s
    rekey=no
    auto=add
EOF
IPSEC_PSK_ESCAPED=$(escape_ipsec_psk "$IPSEC_PSK")
printf ': PSK "%s"\n' "$IPSEC_PSK_ESCAPED" > /etc/ipsec.secrets
unset IPSEC_PSK IPSEC_PSK_ESCAPED
chmod 600 /etc/ipsec.secrets

install -d -m 0755 /etc/xl2tpd
cat > /etc/xl2tpd/xl2tpd.conf <<'EOF'
[global]
port = 1701
[lns default]
ip range = 192.168.42.10-192.168.42.250
local ip = 192.168.42.1
require authentication = yes
name = l2tp-server
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
EOF
cat > /etc/ppp/options.xl2tpd <<'EOF'
ipcp-accept-local
ipcp-accept-remote
ms-dns 1.1.1.1
ms-dns 8.8.8.8
noccp
auth
refuse-pap
refuse-chap
refuse-eap
require-mschap-v2
require-mppe-128
name l2tp-server
mtu 1400
mru 1400
lock
proxyarp
connect-delay 5000
lcp-echo-interval 30
lcp-echo-failure 4
EOF
if [[ ! -e /etc/ppp/chap-secrets ]]; then
  printf '# MULTI-X managed L2TP users. Managed entries are added by the panel.\n' > /etc/ppp/chap-secrets
fi
chmod 600 /etc/ppp/chap-secrets
install -m 0750 scripts/multix-ppp-up /etc/ppp/ip-up.d/99-multix
install -m 0750 scripts/multix-ppp-down /etc/ppp/ip-down.d/99-multix
install -m 0755 scripts/multix-l2tp-diagnose /usr/local/sbin/multi-x-l2tp-diagnose

# OpenVPN certificate material and server configuration.
OPENVPN_DIR=/etc/multi-x/openvpn
install -d -o root -g multix-openvpn -m 0750 "$OPENVPN_DIR"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/ca.key"
openssl req -x509 -new -key "$OPENVPN_DIR/ca.key" -sha256 -days 3650 \
  -subj "/CN=MULTI-X OpenVPN CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$OPENVPN_DIR/ca.crt"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/server.key"
openssl req -new -key "$OPENVPN_DIR/server.key" -subj "/CN=$DOMAIN" -out "$OPENVPN_DIR/server.csr"
cat > "$OPENVPN_DIR/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$DOMAIN,IP:$SERVER_IP
EOF
openssl x509 -req -in "$OPENVPN_DIR/server.csr" -CA "$OPENVPN_DIR/ca.crt" \
  -CAkey "$OPENVPN_DIR/ca.key" -CAcreateserial -out "$OPENVPN_DIR/server.crt" \
  -days 3650 -sha256 -extfile "$OPENVPN_DIR/server.ext"
chown root:root "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
chmod 0600 "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
rm -f "$OPENVPN_DIR/server.csr" "$OPENVPN_DIR/server.ext" "$OPENVPN_DIR/ca.srl"
openvpn --genkey secret "$OPENVPN_DIR/ta.key"
chown root:multix-openvpn "$OPENVPN_DIR" "$OPENVPN_DIR"/*
chmod 0750 "$OPENVPN_DIR"
chmod 0640 "$OPENVPN_DIR/ca.crt" "$OPENVPN_DIR/server.crt" "$OPENVPN_DIR/ta.key"
cat > "$OPENVPN_DIR/server.conf" <<EOF
port 1194
proto tcp4-server
dev tun0
topology subnet
server 10.8.0.0 255.255.255.0
ifconfig-pool-persist /var/lib/multi-x-openvpn/ipp.txt 600
ca $OPENVPN_DIR/ca.crt
cert $OPENVPN_DIR/server.crt
key $OPENVPN_DIR/server.key
dh none
ecdh-curve prime256v1
tls-crypt $OPENVPN_DIR/ta.key
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
verify-client-cert none
# Keep the login username separate from the TLS Common Name: OpenVPN limits
# username-as-common-name to 64 characters; stock OpenVPN credential fields accept 127 bytes.
duplicate-cn
script-security 2
auth-user-pass-verify /opt/multi-x/scripts/multix-openvpn-auth via-file
client-connect /opt/multi-x/scripts/multix-openvpn-connect
client-disconnect /opt/multi-x/scripts/multix-openvpn-disconnect
max-clients 250
keepalive 10 60
persist-key
persist-tun
user multi-x-openvpn
group multix-openvpn
status /run/multi-x-openvpn/status.log 1
status-version 2
management /run/multi-x-openvpn/mgmt.sock unix
push "redirect-gateway def1"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.8.8"
verb 3
EOF
chown root:multix-openvpn "$OPENVPN_DIR/server.conf"
chmod 0640 "$OPENVPN_DIR/server.conf"
chown root:multix-openvpn scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
chmod 0750 scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
{
  cat <<EOF
client
dev tun
proto tcp4-client
remote $DOMAIN 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.2
auth SHA256
auth-user-pass
auth-nocache
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
verb 3
<ca>
EOF
  cat "$OPENVPN_DIR/ca.crt"
  printf '</ca>\n<tls-crypt>\n'
  cat "$OPENVPN_DIR/ta.key"
  printf '</tls-crypt>\n'
} > "$OPENVPN_DIR/client-template.ovpn"
chown root:multix-openvpn "$OPENVPN_DIR/client-template.ovpn"
chmod 0640 "$OPENVPN_DIR/client-template.ovpn"

cat > /etc/sysctl.d/90-multi-x.conf <<'EOF'
net.ipv4.ip_forward=1
EOF
sysctl --system

for rule in \
  "-p udp --dport 500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p udp --dport 4500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 1194 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 80 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 443 -m comment --comment MULTI-X -j ACCEPT"; do
  # shellcheck disable=SC2086
  iptables -C INPUT $rule 2>/dev/null || iptables -I INPUT 1 $rule
done
iptables -C INPUT -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
iptables -C FORWARD -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
netfilter-persistent save

install -m 0644 systemd/multi-x-wireguard@.service /etc/systemd/system/multi-x-wireguard@.service
install -m 0644 systemd/multi-x-wireguard-boot.service /etc/systemd/system/multi-x-wireguard-boot.service
install -m 0644 systemd/multi-x-engine.service /etc/systemd/system/multi-x-engine.service
install -m 0644 systemd/multi-x-web.service /etc/systemd/system/multi-x-web.service
install -m 0644 systemd/multi-x-accounting.service /etc/systemd/system/multi-x-accounting.service
install -m 0644 systemd/multi-x-openvpn.service /etc/systemd/system/multi-x-openvpn.service
install -m 0644 systemd/multi-x-openvpn-accounting.service /etc/systemd/system/multi-x-openvpn-accounting.service
install -m 0644 systemd/multi-x-bot.service /etc/systemd/system/multi-x-bot.service
cat > /etc/nginx/sites-available/multi-x <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    client_max_body_size 6m;
    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
ln -sfn /etc/nginx/sites-available/multi-x /etc/nginx/sites-enabled/multi-x
rm -f /etc/nginx/sites-enabled/default
nginx -t

systemctl daemon-reload
# Debian package post-install scripts may start these daemons before our
# configuration is written. Restart explicitly so the generated config loads.
systemctl enable strongswan-starter xl2tpd
systemctl restart strongswan-starter xl2tpd
systemctl enable --now multi-x-engine multi-x-accounting multi-x-web nginx multi-x-wireguard-boot
systemctl enable --now multi-x-openvpn
systemctl enable --now multi-x-openvpn-accounting
if [[ -n "$BOT_TOKEN" ]]; then systemctl enable --now multi-x-bot; fi

# Do not declare installation successful merely because systemd accepted the
# unit start request. Wait for the ASGI app behind nginx and fail with useful
# diagnostics instead of leaving the operator with a silent 502 page.
WEB_READY=0
for attempt in {1..30}; do
  if curl --silent --show-error --fail --max-time 3 \
      -H "Host: $DOMAIN" http://127.0.0.1:8765/ >/dev/null 2>&1; then
    WEB_READY=1
    break
  fi
  sleep 2
done
if [[ "$WEB_READY" != 1 ]]; then
  echo "[ERROR] MULTI-X web application did not become ready on 127.0.0.1:8765."
  echo "===== multi-x-web status ====="
  systemctl --no-pager --full status multi-x-web || true
  echo "===== multi-x-web journal ====="
  journalctl -u multi-x-web -n 100 --no-pager || true
  echo "===== multi-x-engine status ====="
  systemctl --no-pager --full status multi-x-engine || true
  echo "===== multi-x-engine journal ====="
  journalctl -u multi-x-engine -n 60 --no-pager || true
  die "Web health check failed; SSL setup was not attempted."
fi

certbot --nginx --non-interactive --agree-tos --redirect -m "$EMAIL" -d "$DOMAIN"
systemctl reload nginx

exec >/dev/tty 2>&1
echo
echo "================ MULTI-X INSTALL COMPLETE ================"
echo "Panel URL:       https://$DOMAIN/"
echo "Admin username:  $ADMIN_USER"
echo "Admin password:  $ADMIN_PASSWORD"
echo "Server IPv4:     $SERVER_IP"
echo "IPsec PSK:       configured (not displayed; keep the value you entered securely)"
echo "Online gateway:  $([[ -n "$ZARINPAL_MERCHANT_ID" ]] && echo "ZarinPal configured" || echo "disabled (no merchant ID)")"
echo "L2TP subnet:     192.168.42.0/24"
echo "Egress interface: $WAN_IF"
echo "Log file:        $LOG"
echo "L2TP diagnostics: sudo multi-x-l2tp-diagnose"
echo "Save the admin password and the IPsec PSK you entered securely. The PSK is never printed or written to the install log."
echo "==========================================================="

[[ "$SERVER_LOCATION" =~ $SERVER_LOCATION_RE ]] || die "Server location must use simple letters, numbers, spaces or , . _ -."
[[ -n "$ADMIN_USER" ]] || ADMIN_USER=admin
[[ "$ADMIN_USER" =~ ^[A-Za-z0-9_.-]{2,48}$ ]] || die "Invalid administrator username."
for port in 80 443; do
  ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$port$" && die "TCP port $port is already in use."
done
read -r -p "ZarinPal merchant ID (optional, Enter to disable online gateway): " ZARINPAL_MERCHANT_ID <&3
if [[ -n "$ZARINPAL_MERCHANT_ID" && ! "$ZARINPAL_MERCHANT_ID" =~ ^[A-Za-z0-9_-]{8,80}$ ]]; then die "Invalid ZarinPal merchant ID format."; fi
ZARINPAL_SANDBOX=0
if [[ -n "$ZARINPAL_MERCHANT_ID" ]]; then
  read -r -p "Use ZarinPal sandbox? [y/N]: " SANDBOX_ANSWER <&3
  [[ "$SANDBOX_ANSWER" =~ ^[Yy]$ ]] && ZARINPAL_SANDBOX=1
fi
read -r -p "Telegram bot token (optional, Enter to skip): " BOT_TOKEN <&3
if [[ -n "$BOT_TOKEN" && ! "$BOT_TOKEN" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ ]]; then die "Invalid Telegram bot token format."; fi
ADMIN_IDS=""
if [[ -n "$BOT_TOKEN" ]]; then
  read -r -p "Telegram numeric administrator IDs (comma-separated): " ADMIN_IDS <&3
  [[ "$ADMIN_IDS" =~ ^[0-9]+(,[0-9]+)*$ ]] || die "Valid numeric Telegram administrator IDs are required."
fi
read -r -s -p "L2TP/IPsec pre-shared key (IPsec PSK, any length; avoid line breaks): " IPSEC_PSK <&3
echo
[[ -n "$IPSEC_PSK" ]] || die "IPsec PSK cannot be empty."

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl git openssl nginx certbot python3-certbot-nginx python3 python3-venv python3-pip strongswan-starter libstrongswan-standard-plugins xl2tpd ppp openvpn wireguard-tools nftables iptables iptables-persistent

WAN_IF=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[[ -n "$WAN_IF" ]] || die "Could not detect the default IPv4 egress interface."
SERVER_IP=$(curl -4fsS --max-time 8 https://api.ipify.org || hostname -I | awk '{print $1}')
[[ -n "$SERVER_IP" ]] || die "Could not determine public IPv4."
DOMAIN_IP=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1 {print $1}')
[[ "$DOMAIN_IP" == "$SERVER_IP" ]] || die "DNS for $DOMAIN must resolve directly to $SERVER_IP before installation (disable proxying during setup)."

APP_DIR=/opt/multi-x
[[ ! -e "$APP_DIR" ]] || die "$APP_DIR already exists; refusing to overwrite."
# The installer starts with umask 077 to protect secrets, but that umask must
# not make the application checkout or virtualenv inaccessible/non-executable.
# Use a normal software-tree umask while cloning and building the venv; restore
# the restrictive umask before creating credentials and private configuration.
umask 022
git clone --depth 1 --single-branch --branch "$INSTALL_REF" https://github.com/amiinnoriizade-lang/multi-x.git "$APP_DIR"
chmod 0755 "$APP_DIR"
cd "$APP_DIR"
getent group multix >/dev/null 2>&1 || groupadd --system multix
id multix >/dev/null 2>&1 || useradd --system --gid multix --no-create-home --shell /usr/sbin/nologin multix
getent group multix-openvpn >/dev/null 2>&1 || groupadd --system multix-openvpn
id multi-x-openvpn >/dev/null 2>&1 || useradd --system --gid multix-openvpn --no-create-home --shell /usr/sbin/nologin multi-x-openvpn
usermod -a -G multix-openvpn multix
install -d -o root -g multix -m 2770 /var/lib/multi-x
install -d -o root -g multix-openvpn -m 2770 /var/lib/multi-x-openvpn
install -d -o multix -g multix -m 2770 /var/lib/multi-x/receipts
install -d -o root -g root -m 0700 /etc/multi-x
install -d -o root -g root -m 0700 /etc/multi-x/wireguard
printf 'wireguard\ntun\n' > /etc/modules-load.d/multi-x-wireguard.conf
modprobe wireguard || die "WireGuard kernel module could not be loaded."
modprobe tun || die "TUN kernel module could not be loaded."
[[ -c /dev/net/tun ]] || die "/dev/net/tun is unavailable; OpenVPN cannot start."
install -d -o root -g multix -m 0750 /run/l2tp-online
install -m 0644 "$APP_DIR/systemd/multi-x.conf" /etc/tmpfiles.d/multi-x.conf
systemd-tmpfiles --create /etc/tmpfiles.d/multi-x.conf
python3 -m venv "$APP_DIR/.venv"
# Ensure the interpreter and scripts remain executable even on hosts whose
# filesystem/umask defaults interfere with venv's copied interpreter.
chmod 0755 "$APP_DIR/.venv" "$APP_DIR/.venv/bin"
chmod 0755 "$APP_DIR/.venv/bin/python" "$APP_DIR/.venv/bin/python3" "$APP_DIR/.venv/bin/python3.12" 2>/dev/null || true
"$APP_DIR/.venv/bin/python" -m pip install --upgrade pip
"$APP_DIR/.venv/bin/python" -m pip install -r requirements.txt
# Runtime services use the unprivileged multix account; make code and venv
# traversable/readable without exposing generated secrets (stored under /etc).
chmod -R a+rX "$APP_DIR"
umask 077

SESSION_SECRET=$(openssl rand -hex 48)
ADMIN_PASSWORD=$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-32)
cat > /etc/multi-x/multi-x.env <<EOF
MULTIX_SESSION_SECRET=$SESSION_SECRET
MULTIX_ADMIN_USER=$ADMIN_USER
MULTIX_ADMIN_PASSWORD=$ADMIN_PASSWORD
MULTIX_DB=/var/lib/multi-x/multix.sqlite3
MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3
MULTIX_CHAP_SECRETS=/etc/ppp/chap-secrets
MULTIX_ONLINE_DIR=/run/l2tp-online
MULTIX_RECEIPTS_DIR=/var/lib/multi-x/receipts
MULTIX_PUBLIC_URL=https://$DOMAIN
MULTIX_SERVER_LOCATION="$SERVER_LOCATION"
MULTIX_ZARINPAL_MERCHANT_ID=$ZARINPAL_MERCHANT_ID
MULTIX_ZARINPAL_SANDBOX=$ZARINPAL_SANDBOX
MULTIX_TELEGRAM_BOT_TOKEN=$BOT_TOKEN
MULTIX_TELEGRAM_ADMIN_IDS=$ADMIN_IDS
EOF
chmod 600 /etc/multi-x/multi-x.env
runuser -u multix -- env MULTIX_OPENVPN_DB=/var/lib/multi-x-openvpn/openvpn.sqlite3 \
  "$APP_DIR/.venv/bin/python" -c 'import os, openvpn_engine; openvpn_engine.init_schema(os.environ["MULTIX_OPENVPN_DB"])'
chown multix:multix-openvpn /var/lib/multi-x-openvpn/openvpn.sqlite3
chmod 0660 /var/lib/multi-x-openvpn/openvpn.sqlite3

cat > /etc/ipsec.conf <<'EOF'
config setup
    uniqueids=no
conn L2TP-PSK
    keyexchange=ikev1
    type=transport
    authby=psk
    left=%defaultroute
    leftprotoport=17/1701
    right=%any
    rightprotoport=17/%any
    ike=aes256-sha1-modp2048,aes128-sha1-modp2048
    esp=aes256-sha1
    forceencaps=yes
    dpdaction=clear
    dpddelay=30s
    rekey=no
    auto=add
EOF
IPSEC_PSK_ESCAPED=$(escape_ipsec_psk "$IPSEC_PSK")
printf ': PSK "%s"\n' "$IPSEC_PSK_ESCAPED" > /etc/ipsec.secrets
unset IPSEC_PSK IPSEC_PSK_ESCAPED
chmod 600 /etc/ipsec.secrets

install -d -m 0755 /etc/xl2tpd
cat > /etc/xl2tpd/xl2tpd.conf <<'EOF'
[global]
port = 1701
[lns default]
ip range = 192.168.42.10-192.168.42.250
local ip = 192.168.42.1
require authentication = yes
name = l2tp-server
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
EOF
cat > /etc/ppp/options.xl2tpd <<'EOF'
ipcp-accept-local
ipcp-accept-remote
ms-dns 1.1.1.1
ms-dns 8.8.8.8
noccp
auth
refuse-pap
refuse-chap
refuse-eap
require-mschap-v2
require-mppe-128
name l2tp-server
mtu 1400
mru 1400
lock
proxyarp
connect-delay 5000
lcp-echo-interval 30
lcp-echo-failure 4
EOF
if [[ ! -e /etc/ppp/chap-secrets ]]; then
  printf '# MULTI-X managed L2TP users. Managed entries are added by the panel.\n' > /etc/ppp/chap-secrets
fi
chmod 600 /etc/ppp/chap-secrets
install -m 0750 scripts/multix-ppp-up /etc/ppp/ip-up.d/99-multix
install -m 0750 scripts/multix-ppp-down /etc/ppp/ip-down.d/99-multix
install -m 0755 scripts/multix-l2tp-diagnose /usr/local/sbin/multi-x-l2tp-diagnose

# OpenVPN certificate material and server configuration.
OPENVPN_DIR=/etc/multi-x/openvpn
install -d -o root -g multix-openvpn -m 0750 "$OPENVPN_DIR"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/ca.key"
openssl req -x509 -new -key "$OPENVPN_DIR/ca.key" -sha256 -days 3650 \
  -subj "/CN=MULTI-X OpenVPN CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$OPENVPN_DIR/ca.crt"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OPENVPN_DIR/server.key"
openssl req -new -key "$OPENVPN_DIR/server.key" -subj "/CN=$DOMAIN" -out "$OPENVPN_DIR/server.csr"
cat > "$OPENVPN_DIR/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$DOMAIN,IP:$SERVER_IP
EOF
openssl x509 -req -in "$OPENVPN_DIR/server.csr" -CA "$OPENVPN_DIR/ca.crt" \
  -CAkey "$OPENVPN_DIR/ca.key" -CAcreateserial -out "$OPENVPN_DIR/server.crt" \
  -days 3650 -sha256 -extfile "$OPENVPN_DIR/server.ext"
chown root:root "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
chmod 0600 "$OPENVPN_DIR/ca.key" "$OPENVPN_DIR/server.key"
rm -f "$OPENVPN_DIR/server.csr" "$OPENVPN_DIR/server.ext" "$OPENVPN_DIR/ca.srl"
openvpn --genkey secret "$OPENVPN_DIR/ta.key"
chown root:multix-openvpn "$OPENVPN_DIR" "$OPENVPN_DIR"/*
chmod 0750 "$OPENVPN_DIR"
chmod 0640 "$OPENVPN_DIR/ca.crt" "$OPENVPN_DIR/server.crt" "$OPENVPN_DIR/ta.key"
cat > "$OPENVPN_DIR/server.conf" <<EOF
port 1194
proto tcp4-server
dev tun0
topology subnet
server 10.8.0.0 255.255.255.0
ifconfig-pool-persist /var/lib/multi-x-openvpn/ipp.txt 600
ca $OPENVPN_DIR/ca.crt
cert $OPENVPN_DIR/server.crt
key $OPENVPN_DIR/server.key
dh none
ecdh-curve prime256v1
tls-crypt $OPENVPN_DIR/ta.key
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
verify-client-cert none
# Keep the login username separate from the TLS Common Name: OpenVPN limits
# username-as-common-name to 64 characters; stock OpenVPN credential fields accept 127 bytes.
duplicate-cn
script-security 2
auth-user-pass-verify /opt/multi-x/scripts/multix-openvpn-auth via-file
client-connect /opt/multi-x/scripts/multix-openvpn-connect
client-disconnect /opt/multi-x/scripts/multix-openvpn-disconnect
max-clients 250
keepalive 10 60
persist-key
persist-tun
user multi-x-openvpn
group multix-openvpn
status /run/multi-x-openvpn/status.log 1
status-version 2
management /run/multi-x-openvpn/mgmt.sock unix
push "redirect-gateway def1"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.8.8"
verb 3
EOF
chown root:multix-openvpn "$OPENVPN_DIR/server.conf"
chmod 0640 "$OPENVPN_DIR/server.conf"
chown root:multix-openvpn scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
chmod 0750 scripts/multix-openvpn-auth scripts/multix-openvpn-connect scripts/multix-openvpn-disconnect
{
  cat <<EOF
client
dev tun
proto tcp4-client
remote $DOMAIN 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.2
auth SHA256
auth-user-pass
auth-nocache
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
verb 3
<ca>
EOF
  cat "$OPENVPN_DIR/ca.crt"
  printf '</ca>\n<tls-crypt>\n'
  cat "$OPENVPN_DIR/ta.key"
  printf '</tls-crypt>\n'
} > "$OPENVPN_DIR/client-template.ovpn"
chown root:multix-openvpn "$OPENVPN_DIR/client-template.ovpn"
chmod 0640 "$OPENVPN_DIR/client-template.ovpn"

cat > /etc/sysctl.d/90-multi-x.conf <<'EOF'
net.ipv4.ip_forward=1
EOF
sysctl --system

for rule in \
  "-p udp --dport 500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p udp --dport 4500 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 1194 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 80 -m comment --comment MULTI-X -j ACCEPT" \
  "-p tcp --dport 443 -m comment --comment MULTI-X -j ACCEPT"; do
  # shellcheck disable=SC2086
  iptables -C INPUT $rule 2>/dev/null || iptables -I INPUT 1 $rule
done
iptables -C INPUT -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport 1701 -m policy --dir in --pol ipsec -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i ppp+ -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 192.168.42.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
iptables -C FORWARD -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i tun0 -o "$WAN_IF" -m comment --comment MULTI-X -j ACCEPT
iptables -C FORWARD -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$WAN_IF" -o tun0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment MULTI-X -j ACCEPT
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -m comment --comment MULTI-X -j MASQUERADE
netfilter-persistent save

install -m 0644 systemd/multi-x-wireguard@.service /etc/systemd/system/multi-x-wireguard@.service
install -m 0644 systemd/multi-x-wireguard-boot.service /etc/systemd/system/multi-x-wireguard-boot.service
install -m 0644 systemd/multi-x-engine.service /etc/systemd/system/multi-x-engine.service
install -m 0644 systemd/multi-x-web.service /etc/systemd/system/multi-x-web.service
install -m 0644 systemd/multi-x-accounting.service /etc/systemd/system/multi-x-accounting.service
install -m 0644 systemd/multi-x-openvpn.service /etc/systemd/system/multi-x-openvpn.service
install -m 0644 systemd/multi-x-openvpn-accounting.service /etc/systemd/system/multi-x-openvpn-accounting.service
install -m 0644 systemd/multi-x-bot.service /etc/systemd/system/multi-x-bot.service
cat > /etc/nginx/sites-available/multi-x <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    client_max_body_size 6m;
    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
ln -sfn /etc/nginx/sites-available/multi-x /etc/nginx/sites-enabled/multi-x
rm -f /etc/nginx/sites-enabled/default
nginx -t

systemctl daemon-reload
# Debian package post-install scripts may start these daemons before our
# configuration is written. Restart explicitly so the generated config loads.
systemctl enable strongswan-starter xl2tpd
systemctl restart strongswan-starter xl2tpd
systemctl enable --now multi-x-engine multi-x-accounting multi-x-web nginx multi-x-wireguard-boot
systemctl enable --now multi-x-openvpn
systemctl enable --now multi-x-openvpn-accounting
if [[ -n "$BOT_TOKEN" ]]; then systemctl enable --now multi-x-bot; fi

# Do not declare installation successful merely because systemd accepted the
# unit start request. Wait for the ASGI app behind nginx and fail with useful
# diagnostics instead of leaving the operator with a silent 502 page.
WEB_READY=0
for attempt in {1..30}; do
  if curl --silent --show-error --fail --max-time 3 \
      -H "Host: $DOMAIN" http://127.0.0.1:8765/ >/dev/null 2>&1; then
    WEB_READY=1
    break
  fi
  sleep 2
done
if [[ "$WEB_READY" != 1 ]]; then
  echo "[ERROR] MULTI-X web application did not become ready on 127.0.0.1:8765."
  echo "===== multi-x-web status ====="
  systemctl --no-pager --full status multi-x-web || true
  echo "===== multi-x-web journal ====="
  journalctl -u multi-x-web -n 100 --no-pager || true
  echo "===== multi-x-engine status ====="
  systemctl --no-pager --full status multi-x-engine || true
  echo "===== multi-x-engine journal ====="
  journalctl -u multi-x-engine -n 60 --no-pager || true
  die "Web health check failed; SSL setup was not attempted."
fi

certbot --nginx --non-interactive --agree-tos --redirect -m "$EMAIL" -d "$DOMAIN"
systemctl reload nginx

exec >/dev/tty 2>&1
echo
echo "================ MULTI-X INSTALL COMPLETE ================"
echo "Panel URL:       https://$DOMAIN/"
echo "Admin username:  $ADMIN_USER"
echo "Admin password:  $ADMIN_PASSWORD"
echo "Server IPv4:     $SERVER_IP"
echo "IPsec PSK:       configured (not displayed; keep the value you entered securely)"
echo "Online gateway:  $([[ -n "$ZARINPAL_MERCHANT_ID" ]] && echo "ZarinPal configured" || echo "disabled (no merchant ID)")"
echo "L2TP subnet:     192.168.42.0/24"
echo "Egress interface: $WAN_IF"
echo "Log file:        $LOG"
echo "L2TP diagnostics: sudo multi-x-l2tp-diagnose"
echo "Save the admin password and the IPsec PSK you entered securely. The PSK is never printed or written to the install log."
echo "==========================================================="

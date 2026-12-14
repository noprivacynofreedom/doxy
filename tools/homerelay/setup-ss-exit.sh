#!/usr/bin/env bash
# Doxy: make the home relay send the PC's tunnel traffic (wg0) out through a Shadowsocks relay on exit relay, TCP and UDP.
#   sudo bash setup-ss-exit.sh --client-file ~/doxy-ss-client.txt     set up (file comes from harden-exitrelay.sh)
#   sudo bash setup-ss-exit.sh --remove                                put the home relay back to leaving via its home line
# Run setup-wireguard.sh first. Only the PC's traffic (source 10.10.0.0/24) is moved; the home relay's own traffic is untouched.
# Kill switch: if the relay is down, the PC's traffic is dropped, never sent out the home line.
set -euo pipefail

TUN=ss0
TUN_ADDR=10.255.0.1/24
TABLE=100
NET=10.10.0.0/24
WG_IF=wg0
DIR=/etc/wireguard
NFT="$DIR/doxy-nft.rules"
PORT=51820
CONF_DIR=/etc/doxy-ss
SERVICE=doxy-sslocal

[ "$(id -u)" -eq 0 ] || { echo "Run this with sudo."; exit 1; }

CLIENT_FILE=""; MODE=setup
while [ $# -gt 0 ]; do
  case "$1" in
    --client-file) CLIENT_FILE="${2:-}"; shift 2 ;;
    --remove) MODE=remove; shift ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

write_nft() {   # $1 = interface the PC's traffic may leave through, $2 = "nat" to masquerade on it
  local out="$1" lan_net
  lan_net=$(python3 -c 'import ipaddress,sys;print(ipaddress.ip_interface(sys.argv[1]).network)' \
    "$(ip -4 -o addr show dev "$(ip -4 route show default | awk '{print $5; exit}')" | awk '{print $4; exit}')")
  {
    cat <<EOF
table inet doxy_wg {
  chain input {
    type filter hook input priority -5; policy accept;
    meta nfproto ipv6 udp dport $PORT drop
    udp dport $PORT ip saddr != $lan_net drop
  }
  chain forward {
    type filter hook forward priority -5; policy accept;
    iifname "$WG_IF" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } drop
    iifname "$WG_IF" oifname != "$out" drop
    oifname "$WG_IF" iifname != "$out" drop
  }
EOF
    if [ "${2:-}" = nat ]; then
      cat <<EOF
  chain post {
    type nat hook postrouting priority 100; policy accept;
    ip saddr $NET oifname "$out" masquerade
  }
EOF
    fi
    echo "}"
  } > "$NFT"
  nft delete table inet doxy_wg 2>/dev/null || true
  nft -f "$NFT"
}

if [ "$MODE" = remove ]; then
  systemctl disable --now "$SERVICE" 2>/dev/null || true
  ip rule del iif "$WG_IF" lookup "$TABLE" 2>/dev/null || true
  ip route flush table "$TABLE" 2>/dev/null || true
  rm -rf "$CONF_DIR" /etc/systemd/system/$SERVICE.service
  systemctl daemon-reload
  write_nft "$(ip -4 route show default | awk '{print $5; exit}')" nat
  echo "Removed. The PC's traffic leaves through the home relay's home line again."
  exit 0
fi

[ -f "$CLIENT_FILE" ] || { echo "Give the file from the exit relay VM: --client-file PATH (server, port, cipher, password lines)."; exit 1; }
[ -f "$NFT" ] || { echo "Run setup-wireguard.sh first."; exit 1; }
SERVER=$(awk -F': *' '/^server:/ {print $2; exit}' "$CLIENT_FILE" | tr -d ' ')
SPORT=$(awk -F': *' '/^port:/ {print $2; exit}' "$CLIENT_FILE" | awk '{print $1}')
METHOD=$(awk -F': *' '/^cipher:/ {print $2; exit}' "$CLIENT_FILE" | tr -d ' ')
PASS=$(awk -F': *' '/^password:/ {sub(/^password: */,""); print; exit}' "$CLIENT_FILE")
[ -n "$SERVER" ] && [ -n "$SPORT" ] && [ -n "$METHOD" ] && [ -n "$PASS" ] || { echo "Could not read the client file."; exit 1; }

# The same checksum-verified Shadowsocks-rust build the exit relay script uses.
if ! command -v sslocal >/dev/null; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl xz-utils ca-certificates >/dev/null
  case "$(uname -m)" in
    x86_64) ARCH=x86_64 ;;
    aarch64) ARCH=aarch64 ;;
    armv7l) ARCH=armv7 ;;
    *) echo "Unsupported CPU $(uname -m)"; exit 1 ;;
  esac
  TAG=$(curl -fsSL https://api.github.com/repos/shadowsocks/shadowsocks-rust/releases/latest | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | sed -n 1p)
  case "$ARCH" in armv7) TRIPLE=armv7-unknown-linux-gnueabihf ;; *) TRIPLE=$ARCH-unknown-linux-gnu ;; esac
  FILE="shadowsocks-$TAG.$TRIPLE.tar.xz"
  WORK=$(mktemp -d)
  curl -fsSL -o "$WORK/$FILE" "https://github.com/shadowsocks/shadowsocks-rust/releases/download/$TAG/$FILE"
  curl -fsSL -o "$WORK/$FILE.sha256" "https://github.com/shadowsocks/shadowsocks-rust/releases/download/$TAG/$FILE.sha256"
  ( cd "$WORK" && sha256sum -c "$FILE.sha256" ) || { echo "Checksum FAILED. Not installing."; exit 1; }
  tar -xJf "$WORK/$FILE" -C "$WORK" sslocal
  install -m 755 "$WORK/sslocal" /usr/local/bin/sslocal
  rm -rf "$WORK"
fi

id doxyss >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin doxyss
install -d -m 750 -o root -g doxyss "$CONF_DIR"
umask 077
cat > "$CONF_DIR/config.json" <<EOF
{
  "server": "$SERVER",
  "server_port": $SPORT,
  "method": "$METHOD",
  "password": "$PASS",
  "mode": "tcp_and_udp",
  "locals": [
    { "protocol": "tun", "tun_interface_name": "$TUN", "tun_interface_address": "$TUN_ADDR" }
  ],
  "log": { "level": 0 }
}
EOF
chown root:doxyss "$CONF_DIR/config.json"; chmod 640 "$CONF_DIR/config.json"

cat > /etc/systemd/system/$SERVICE.service <<EOF
[Unit]
Description=Doxy Shadowsocks exit (tunnel mode)
After=network-online.target wg-quick@$WG_IF.service
Wants=network-online.target

[Service]
User=doxyss
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
DeviceAllow=/dev/net/tun rw
ExecStart=/usr/local/bin/sslocal -c $CONF_DIR/config.json
ExecStartPost=+/bin/sh -c 'for i in 1 2 3 4 5 6 7 8 9 10; do ip link show $TUN >/dev/null 2>&1 && break; sleep 1; done; ip route replace default dev $TUN table $TABLE; ip rule show | grep -q "iif $WG_IF lookup $TABLE" || ip rule add iif $WG_IF lookup $TABLE priority 100'
ExecStopPost=+/bin/sh -c 'ip rule del iif $WG_IF lookup $TABLE 2>/dev/null; ip route flush table $TABLE 2>/dev/null; true'
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now "$SERVICE" >/dev/null 2>&1
sleep 3

# Kill switch now points at the relay's tunnel: wg0 traffic may leave ONLY through $TUN, with no NAT.
write_nft "$TUN"

echo
echo "---- checks ----"
echo -n "relay service:  "; systemctl is-active "$SERVICE"
echo -n "relay tunnel:   "; ip -br addr show "$TUN" 2>&1 | awk '{print $1, $2, $3}'
echo -n "policy rule:    "; ip rule show | grep "$TABLE" || echo MISSING
echo -n "route table:    "; ip route show table "$TABLE" || true
echo
echo "Delete the relay password file now:  shred -u $CLIENT_FILE"

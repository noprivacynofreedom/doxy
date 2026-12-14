#!/usr/bin/env bash
# Doxy: WireGuard server on the home relay device (PC -> home relay, UDP + DNS inside one encrypted tunnel).
#   sudo bash setup-wireguard.sh                     set up (keys are kept; refuses once the exit relay relay is set up)
#   sudo bash setup-wireguard.sh --upstream IFACE    force the interface traffic leaves through
#   sudo bash setup-wireguard.sh --remove            take everything back out
# Needs: Debian-based Linux / Debian / Ubuntu, python3, internet for apt. Touches nothing outside the files named below.
set -euo pipefail

WG_IF=wg0
DIR=/etc/wireguard
CONF="$DIR/$WG_IF.conf"
NFT="$DIR/doxy-nft.rules"
SYSCTL=/etc/sysctl.d/99-doxy-wg.conf
HOME_IP=10.10.0.1
PC_IP=10.10.0.2
NET=10.10.0.0/24
PORT=51820
MTU=1280          # nested tunnels later need the inner layer at 1280

[ "$(id -u)" -eq 0 ] || { echo "Run this with sudo."; exit 1; }

UPSTREAM=""
MODE=setup
while [ $# -gt 0 ]; do
  case "$1" in
    --upstream) UPSTREAM="${2:-}"; shift 2 ;;
    --remove) MODE=remove; shift ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

if [ "$MODE" = remove ]; then
  systemctl disable --now "wg-quick@$WG_IF" 2>/dev/null || true
  nft delete table inet doxy_wg 2>/dev/null || true
  rm -f "$CONF" "$NFT" "$SYSCTL" "$DIR"/doxy-*.key "$DIR"/doxy-*.psk
  command -v ufw >/dev/null && ufw delete allow "$PORT"/udp >/dev/null 2>&1 || true
  echo "Removed. (Packages left installed; 'sudo apt remove wireguard' if you want them gone.)"
  exit 0
fi

# Run again over the relay stage, this would point the firewall back at the home line.
if [ -e /etc/systemd/system/doxy-sslocal.service ]; then
  echo "The relay to exit relay is set up on this home relay. Running this again would send traffic out your home line. Nothing was changed."
  echo "To start over: sudo bash setup-ss-exit.sh --remove, then run this again, then setup-ss-exit.sh again."
  exit 1
fi

DEFAULT_IF=$(ip -4 route show default | awk '{print $5; exit}')
[ -n "$DEFAULT_IF" ] || { echo "No default route found; is the home relay online?"; exit 1; }

if [ -z "$UPSTREAM" ]; then
  for i in CloudflareWARP warp wgcf; do
    if ip link show "$i" >/dev/null 2>&1; then UPSTREAM="$i"; break; fi
  done
fi
[ -n "$UPSTREAM" ] || UPSTREAM="$DEFAULT_IF"
ip link show "$UPSTREAM" >/dev/null 2>&1 || { echo "Interface $UPSTREAM does not exist."; exit 1; }

LAN_CIDR=$(ip -4 -o addr show dev "$DEFAULT_IF" | awk '{print $4; exit}')
LAN_IP=${LAN_CIDR%/*}
LAN_NET=$(python3 -c 'import ipaddress,sys;print(ipaddress.ip_interface(sys.argv[1]).network)' "$LAN_CIDR")

echo "Home relay address ......... $LAN_IP   (LAN $LAN_NET)"
echo "Traffic leaves via . $UPSTREAM"
if [ "$UPSTREAM" = "$DEFAULT_IF" ]; then
  echo "NOTE: no WARP interface found, so traffic leaves through the home line. Use --upstream NAME to change."
fi

apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard-tools nftables >/dev/null

umask 077
mkdir -p "$DIR"
[ -f "$DIR/doxy-homerelay.key" ] || wg genkey > "$DIR/doxy-homerelay.key"
[ -f "$DIR/doxy-pc.key" ] || wg genkey > "$DIR/doxy-pc.key"
[ -f "$DIR/doxy-wg.psk" ] || wg genpsk > "$DIR/doxy-wg.psk"
HOME_PRIV=$(cat "$DIR/doxy-homerelay.key")
PC_PRIV=$(cat "$DIR/doxy-pc.key")
HOME_PUB=$(wg pubkey < "$DIR/doxy-homerelay.key")
PC_PUB=$(wg pubkey < "$DIR/doxy-pc.key")
PSK=$(cat "$DIR/doxy-wg.psk")

# Forwarding on (written to its own file, removed by --remove).
printf 'net.ipv4.ip_forward=1\n' > "$SYSCTL"
sysctl -q -p "$SYSCTL"

# Firewall + kill switch in our own nft table: the home relay never forwards the PC's traffic anywhere but $UPSTREAM,
# never into the home LAN, and the tunnel port only answers the home LAN.
cat > "$NFT" <<EOF
table inet doxy_wg {
  chain input {
    type filter hook input priority -5; policy accept;
    meta nfproto ipv6 udp dport $PORT drop
    udp dport $PORT ip saddr != $LAN_NET drop
  }
  chain forward {
    type filter hook forward priority -5; policy accept;
    iifname "$WG_IF" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } drop
    iifname "$WG_IF" oifname != "$UPSTREAM" drop
    oifname "$WG_IF" iifname != "$UPSTREAM" drop
  }
  chain post {
    type nat hook postrouting priority 100; policy accept;
    ip saddr $NET oifname "$UPSTREAM" masquerade
  }
}
EOF

cat > "$CONF" <<EOF
[Interface]
Address = $HOME_IP/24
ListenPort = $PORT
PrivateKey = $HOME_PRIV
MTU = $MTU
PostUp = nft -f $NFT
PostDown = nft delete table inet doxy_wg

[Peer]
PublicKey = $PC_PUB
PresharedKey = $PSK
AllowedIPs = $PC_IP/32
EOF

# If ufw is on, its default would drop the forwarded packets: open exactly what is needed.
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow from "$LAN_NET" to any port "$PORT" proto udp >/dev/null
  ufw route allow in on "$WG_IF" out on "$UPSTREAM" >/dev/null
  echo "ufw: opened $PORT/udp for the LAN and forwarding $WG_IF -> $UPSTREAM"
fi

systemctl enable "wg-quick@$WG_IF" >/dev/null 2>&1
systemctl restart "wg-quick@$WG_IF"

# What the PC needs. DNS goes inside the tunnel to 1.1.1.1, so the PC's lookups leave from the home relay, not the PC.
OWNER=${SUDO_USER:-root}
OUT=$(getent passwd "$OWNER" | cut -d: -f6)/doxy-pc.conf
cat > "$OUT" <<EOF
[Interface]
PrivateKey = $PC_PRIV
Address = $PC_IP/32
DNS = 1.1.1.1
MTU = $MTU

[Peer]
PublicKey = $HOME_PUB
PresharedKey = $PSK
Endpoint = $LAN_IP:$PORT
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF
chown "$OWNER":"$OWNER" "$OUT"
chmod 600 "$OUT"

echo
echo "---- checks ----"
echo -n "tunnel interface: "; ip -br addr show "$WG_IF" | awk '{print $1, $2, $3}'
echo -n "ip_forward:       "; cat /proc/sys/net/ipv4/ip_forward
echo -n "listening:        "; ss -lunH "sport = :$PORT" | awk '{print $4}' | sed -n 1p
echo -n "firewall table:   "; nft list tables | grep -c doxy_wg | sed 's/1/loaded/; s/0/MISSING/'
echo
echo "PC settings are in: $OUT   (keys inside: treat like a password)"
echo "On the PC:   scp $OWNER@$LAN_IP:doxy-pc.conf .   then delete it on the home relay:  shred -u $OUT"

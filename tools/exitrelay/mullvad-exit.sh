#!/usr/bin/env bash
# Doxy: make the exit relay relay exit through Mullvad.
#   sudo bash mullvad-exit.sh /path/to/mullvad-wireguard.conf
# Only the Shadowsocks service's own outgoing connections go through Mullvad. SSH to the VM stays direct.
# Fail closed: if the Mullvad link is down, the relay's outgoing traffic is dropped, never sent from exit relay's own address,
# and the relay service refuses to start without the Mullvad link. DNS for the relay goes through Mullvad too.
#   sudo bash mullvad-exit.sh --remove     puts the relay back to exiting from exit relay's address
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }

IF=mullvad; TABLE=51822; MARK=0x6d
WGCONF=/etc/wireguard/$IF.conf
NFT=/etc/doxy-mv.nft
DROPIN=/etc/systemd/system/doxy-ss.service.d/mullvad.conf

if [ "${1:-}" = "--remove" ]; then
  systemctl stop doxy-ss 2>/dev/null || true
  rm -f "$DROPIN"
  systemctl disable --now "wg-quick@$IF" doxy-mv-fw 2>/dev/null || true
  rm -f "$WGCONF" "$NFT" /etc/systemd/system/doxy-mv-fw.service
  python3 - <<'PY'
import json
p = "/etc/shadowsocks/config.json"
c = json.load(open(p)); c.pop("dns", None); c.pop("outbound_bind_addr", None)
json.dump(c, open(p, "w"), indent=2)
PY
  systemctl daemon-reload
  systemctl start doxy-ss
  echo "Removed. The relay exits from exit relay's own address again."
  exit 0
fi

IN="${1:?give the path of the Mullvad .conf}"
[ -f "$IN" ] || { echo "No such file: $IN"; exit 1; }
id ss >/dev/null 2>&1 || { echo "The relay user 'ss' does not exist. Run harden-exitrelay.sh first."; exit 1; }
SSUID=$(id -u ss)

val() { sed -n "s/^$1[[:space:]]*=[[:space:]]*//p" "$IN" | sed -n 1p | tr -d '\r'; }   # everything after the FIRST '=' (keys end in '=')
PRIV=$(val PrivateKey); PUB=$(val PublicKey); END=$(val Endpoint)
ADDR4=$(val Address | tr ',' '\n' | grep -v ':' | sed -n 1p | tr -d ' ')
MVDNS=$(val DNS | tr ',' '\n' | sed -n 1p | tr -d ' ')
[ -n "$PRIV" ] && [ -n "$PUB" ] && [ -n "$END" ] && [ -n "$ADDR4" ] || { echo "Could not read the Mullvad file."; exit 1; }
ENDIP=${END%:*}; ENDPORT=${END##*:}
SRC=${ADDR4%%/*}     # the relay binds its outgoing connections to this address; a routing rule sends it into the tunnel

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq wireguard-tools >/dev/null

umask 077
cat > "$WGCONF" <<EOF
[Interface]
PrivateKey = $PRIV
Address = $ADDR4
MTU = 1280
Table = off
PostUp = ip rule add from $SRC lookup $TABLE priority 200; ip route add default dev %i table $TABLE; sysctl -qw net.ipv4.conf.%i.rp_filter=2; systemctl --no-block start doxy-ss
PostDown = ip rule del from $SRC lookup $TABLE priority 200; ip route flush table $TABLE; true

[Peer]
PublicKey = $PUB
AllowedIPs = 0.0.0.0/0
Endpoint = $END
PersistentKeepalive = 25
EOF
chmod 600 "$WGCONF"

# The kill switch lives in its own table, loaded at boot and never removed when the Mullvad link drops.
cat > "$NFT" <<EOF
table ip doxy_mv
delete table ip doxy_mv
table ip6 doxy_mv6
delete table ip6 doxy_mv6
table ip doxy_mv {
  chain guard_out {
    type filter hook output priority 0; policy accept;
    meta skuid $SSUID ip daddr $ENDIP udp dport $ENDPORT accept
    meta skuid $SSUID ct direction original oifname != "lo" oifname != "$IF" drop
  }
}
table ip6 doxy_mv6 {
  chain guard_out {
    type filter hook output priority 0; policy accept;
    meta skuid $SSUID oifname != "lo" drop
  }
}
EOF
nft delete table inet doxy_mv 2>/dev/null || true
nft -c -f "$NFT"

cat > /etc/systemd/system/doxy-mv-fw.service <<EOF
[Unit]
Description=Doxy Mullvad kill switch
Before=network-pre.target wg-quick@$IF.service doxy-ss.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $NFT
ExecStop=/bin/sh -c "/usr/sbin/nft delete table ip doxy_mv; /usr/sbin/nft delete table ip6 doxy_mv6"
[Install]
WantedBy=multi-user.target
EOF

mkdir -p "$(dirname "$DROPIN")"
cat > "$DROPIN" <<EOF
[Unit]
Requires=doxy-mv-fw.service wg-quick@$IF.service
After=doxy-mv-fw.service wg-quick@$IF.service
EOF

# systemd-networkd wipes routing rules it did not create (on a DHCP renewal, for example). Without this the rule that sends
# the relay into Mullvad disappears and the kill switch then blocks everything. Found 3 Dec 2026.
mkdir -p /etc/systemd/networkd.conf.d
printf '[Network]
ManageForeignRoutingPolicyRules=no
ManageForeignRoutes=no
' > /etc/systemd/networkd.conf.d/doxy.conf
systemctl restart systemd-networkd 2>/dev/null || true

# the relay resolves names through Mullvad's DNS, not exit relay's
python3 - "$MVDNS" "$SRC" <<'PY'
import json, sys
p = "/etc/shadowsocks/config.json"
c = json.load(open(p))
if sys.argv[1]:
    c["dns"] = sys.argv[1]
c["outbound_bind_addr"] = sys.argv[2]
json.dump(c, open(p, "w"), indent=2)
PY
chown root:ss /etc/shadowsocks/config.json; chmod 640 /etc/shadowsocks/config.json

systemctl daemon-reload
systemctl enable doxy-mv-fw >/dev/null 2>&1
systemctl restart doxy-mv-fw
systemctl enable --now "wg-quick@$IF" >/dev/null 2>&1
systemctl restart doxy-ss
sleep 8

echo
echo "---- checks ----"
echo -n "Mullvad link:        "; wg show "$IF" latest-handshakes | awk '{print ($2>0) ? "handshake ok" : "NO HANDSHAKE"}'
echo -n "relay service:       "; systemctl is-active doxy-ss
echo -n "via the Mullvad address:  "; curl -4 -s -m 10 --interface "$SRC" https://ifconfig.me || echo "FAILED"
echo
echo -n "your SSH exits from:      "; curl -4 -s -m 10 https://ifconfig.me || echo FAILED
echo
echo -n "relay bound to:           "; python3 -c 'import json;print(json.load(open("/etc/shadowsocks/config.json")).get("outbound_bind_addr"))'
echo "kill switch test (Mullvad down: nothing from the relay may leave through exit relay's own address):"
systemctl stop "wg-quick@$IF"
if sudo -u ss curl -4 -s -m 6 -o /dev/null https://ifconfig.me; then echo "  LEAK: the relay user reached the internet without Mullvad"; else echo "  OK: blocked"; fi
systemctl start "wg-quick@$IF"
sleep 3
echo -n "back up, via Mullvad:     "; curl -4 -s -m 10 --interface "$SRC" https://ifconfig.me || echo "FAILED"
echo
echo -n "relay service after test: "; systemctl is-active doxy-ss

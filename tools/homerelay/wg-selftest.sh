#!/usr/bin/env bash
# Doxy: prove the home relay's own WireGuard server works, with no PC involved.
#   sudo bash wg-selftest.sh
# It makes a temporary client inside a private network namespace on the home relay, connects it to wg0 (using the same
# preshared key as the real PC peer) and pings the tunnel address. It removes everything it made, even on error.
# It never touches the PC peer, the internet route, or the firewall.
set -u
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }

NS=wgt; IFN=wgtest; TESTIP=10.10.0.99; PORT=51820; PSK=/etc/wireguard/doxy-wg.psk
TPUB=""
cleanup() {
  [ -n "$TPUB" ] && wg set wg0 peer "$TPUB" remove 2>/dev/null
  ip netns del "$NS" 2>/dev/null
  ip link del "$IFN" 2>/dev/null
}
trap cleanup EXIT

command -v wg >/dev/null || { echo "FAIL: wg not installed"; exit 1; }
ip link show wg0 >/dev/null 2>&1 || { echo "FAIL: wg0 does not exist (is wg-quick@wg0 running?)"; exit 1; }
LAN_IP=$(ip -4 -o addr show dev eth0 | awk '{print $4; exit}' | cut -d/ -f1)
PIPUB=$(wg show wg0 public-key)
TPRIV=$(wg genkey); TPUB=$(printf '%s' "$TPRIV" | wg pubkey)

echo "== home relay WireGuard server =="
echo "address: $LAN_IP  port: $PORT  public key: $PIPUB"
echo "kernel module: $(lsmod | awk '$1=="wireguard"{print "loaded"}')"
echo "real peers: $(wg show wg0 peers | wc -l)"

PSKARG=""
[ -f "$PSK" ] && PSKARG="$PSK"
if [ -n "$PSKARG" ]; then
  wg set wg0 peer "$TPUB" allowed-ips "$TESTIP/32" preshared-key "$PSK"
else
  wg set wg0 peer "$TPUB" allowed-ips "$TESTIP/32"
fi

ip netns add "$NS"
ip link add "$IFN" type wireguard
printf '%s' "$TPRIV" > /tmp/.wgt.key; chmod 600 /tmp/.wgt.key
if [ -n "$PSKARG" ]; then
  wg set "$IFN" private-key /tmp/.wgt.key peer "$PIPUB" preshared-key "$PSK" endpoint "$LAN_IP:$PORT" allowed-ips 10.10.0.1/32 persistent-keepalive 1
else
  wg set "$IFN" private-key /tmp/.wgt.key peer "$PIPUB" endpoint "$LAN_IP:$PORT" allowed-ips 10.10.0.1/32 persistent-keepalive 1
fi
rm -f /tmp/.wgt.key
ip link set "$IFN" netns "$NS"
ip -n "$NS" addr add "$TESTIP/32" dev "$IFN"
ip -n "$NS" link set "$IFN" mtu 1280 up
ip -n "$NS" link set lo up
ip -n "$NS" route add 10.10.0.1/32 dev "$IFN"

echo
echo "== test: temporary client pings the tunnel address =="
RESULT=FAIL
if ip netns exec "$NS" ping -c 4 -W 2 10.10.0.1; then RESULT=PASS; fi
echo
echo "handshakes seen by the server (peer, seconds-since-epoch; 0 = never):"
wg show wg0 latest-handshakes | awk '{print $1, $2}' | sed "s/$TPUB/TEST-CLIENT/"

echo
echo "== what could block the real PC =="
PC_IP=${PC_IP:-$(echo "${SSH_CLIENT:-}" | cut -d" " -f1)}
echo "ban list entries for the PC (${PC_IP:-unknown}):"
if command -v cscli >/dev/null; then cscli decisions list 2>/dev/null | grep -E "${PC_IP:-No active}|No active" || echo "none"; else echo "(crowdsec not installed)"; fi
echo "kernel messages about wireguard:"
dmesg 2>/dev/null | grep -i wireguard | tail -5 || true
echo "rules mentioning the tunnel port:"
nft list ruleset 2>/dev/null | grep -n -E "51820" || echo "(only the doxy_wg table, shown above, if any)"

echo
if [ "$RESULT" = PASS ]; then
  echo "RESULT: PASS. The home relay's WireGuard server works. The problem is the PC side (key, preshared key or Windows)."
else
  echo "RESULT: FAIL. The home relay's own server could not complete a handshake. The problem is on the home relay."
fi

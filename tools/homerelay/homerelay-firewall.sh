#!/bin/bash
# Doxy home relay host firewall: default deny on inbound. Run on the home relay with sudo.
#   sudo bash homerelay-firewall.sh apply <CS2_HOST_ADDRESS>   loads the rules and arms a 5 minute automatic undo
#   sudo bash homerelay-firewall.sh keep                        after you tested: cancels the undo and makes it permanent
#   sudo bash homerelay-firewall.sh undo                        removes the rules and the permanent service
# UDP 51820 (the PC-to-home relay WireGuard tunnel, tools/homerelay/setup-wireguard.sh) is allowed from the home network too.
# Without it the PC's WireGuard handshake is dropped here (found with an nft trace, 3 Dec 2026).
# Allowed in: SSH, DNS, web, stats and Syncthing from the home network; everything from Tailscale;
# the database from the CS2 host only. Everything else inbound is dropped. Outbound is not restricted.
set -euo pipefail
FILE=/etc/doxy-fw.nft
case "${1:-}" in
apply)
  host="${2:?give the CS2 host address}"
  [[ "$host" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "not an IPv4 address"; exit 1; }
  cat > "$FILE" <<EOF
table inet doxy_fw
delete table inet doxy_fw
table inet doxy_fw {
  chain input {
    type filter hook input priority -5; policy drop;
    ct state established,related accept
    ct state invalid drop
    iifname "lo" accept
    iifname "tailscale0" accept
    ip protocol icmp accept
    meta l4proto ipv6-icmp accept
    udp dport 41641 accept
    udp sport 547 udp dport 546 accept
    ip saddr 192.168.1.0/24 tcp dport { 22, 53, 80, 443, 8091, 22000 } accept
    ip saddr 192.168.1.0/24 udp dport { 53, 123, 22000, 21027, 51820 } accept
    ip6 saddr { fd1c:599b:bdb8:1300::/64, fe80::/10 } tcp dport { 22, 53, 80, 443, 8091, 22000 } accept
    ip6 saddr { fd1c:599b:bdb8:1300::/64, fe80::/10 } udp dport { 53, 123, 22000, 21027 } accept
    ip saddr $host tcp dport 3306 accept
  }
}
EOF
  nft -c -f "$FILE"
  systemd-run --quiet --unit=doxy-fw-undo --on-active=300 /usr/sbin/nft delete table inet doxy_fw
  nft -f "$FILE"
  echo "Rules loaded. They remove themselves in 5 minutes."
  echo "Now test: a NEW ssh window, a DNS lookup from your PC, the CS2 plugin. Then run: sudo bash $0 keep"
  ;;
keep)
  [ -f "$FILE" ] || { echo "run apply first"; exit 1; }
  systemctl stop doxy-fw-undo.timer 2>/dev/null || true
  cat > /etc/systemd/system/doxy-fw.service <<'EOF'
[Unit]
Description=Doxy home relay host firewall
After=network-pre.target
Before=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/doxy-fw.nft
ExecStop=/usr/sbin/nft delete table inet doxy_fw
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable doxy-fw >/dev/null
  nft list table inet doxy_fw >/dev/null && echo "Kept: the rules are loaded and will load at every boot."
  ;;
undo)
  systemctl stop doxy-fw-undo.timer 2>/dev/null || true
  systemctl disable --now doxy-fw 2>/dev/null || true
  nft delete table inet doxy_fw 2>/dev/null || true
  echo "Removed."
  ;;
*) echo "usage: apply <address> | keep | undo"; exit 1;;
esac

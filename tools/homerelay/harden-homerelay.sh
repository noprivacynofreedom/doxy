#!/bin/sh
# Home relay hardening: ignore ICMP redirects, so nothing on the network can re-route the home relay's traffic. Run with sudo.
# Forwarding stays on (the home relay routes the tunnel), and IPv6 settings other than redirects are left alone.
set -eu
[ "$(id -u)" = 0 ] || { echo "Run with sudo."; exit 1; }
cat > /etc/sysctl.d/99-doxy-harden.conf <<'EOF'
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.default.accept_redirects=0
net.ipv4.conf.all.secure_redirects=0
net.ipv4.conf.default.secure_redirects=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
net.ipv6.conf.all.accept_redirects=0
net.ipv6.conf.default.accept_redirects=0
EOF
sysctl -q -p /etc/sysctl.d/99-doxy-harden.conf
for f in /proc/sys/net/ipv4/conf/*/accept_redirects /proc/sys/net/ipv6/conf/*/accept_redirects; do echo 0 > "$f"; done
left=$(cat /proc/sys/net/ipv4/conf/*/accept_redirects /proc/sys/net/ipv6/conf/*/accept_redirects | grep -vc '^0$' || true)
echo "Done. Interfaces still accepting redirects: $left"

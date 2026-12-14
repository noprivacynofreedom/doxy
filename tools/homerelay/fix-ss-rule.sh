#!/usr/bin/env bash
# Doxy: fix the policy rule so only traffic arriving from the PC (wg0) goes into the exit relay relay tunnel.
# The first version matched everything sourced from 10.10.0.0/24, which also caught the home relay's own replies from 10.10.0.1.
#   sudo bash fix-ss-rule.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }
UNIT=/etc/systemd/system/doxy-sslocal.service
[ -f "$UNIT" ] || { echo "No $UNIT. Run setup-ss-exit.sh first."; exit 1; }
sed -i 's#from 10\.10\.0\.0/24 lookup 100#iif wg0 lookup 100#g' "$UNIT"
ip rule del from 10.10.0.0/24 lookup 100 2>/dev/null || true
systemctl daemon-reload
systemctl restart doxy-sslocal
sleep 4
echo "---- checks ----"
echo -n "relay service: "; systemctl is-active doxy-sslocal
echo -n "rule:          "; ip rule show | grep "lookup 100" || echo MISSING
echo -n "route table:   "; ip route show table 100
echo -n "Home relay answers its own tunnel address: "; ping -c1 -W1 10.10.0.1 >/dev/null && echo yes || echo NO

#!/usr/bin/env bash
# Doxy: harden a fresh exit relay Cloud Ubuntu VM and install a Shadowsocks-2022 relay that only your home can talk to.
#   sudo bash harden-exitrelay.sh --home-ip 203.0.113.7 [--ss-port 4433] [--ssh-port 22]
# Run it over SSH from your home connection. A safety timer undoes the firewall after 3 minutes unless you confirm.
# Prints nothing secret to the screen; the client details go to /root/doxy-ss-client.txt (mode 600).
set -euo pipefail

HOME_IP=""; SS_PORT=""; SSH_PORT=22
while [ $# -gt 0 ]; do
  case "$1" in
    --home-ip) HOME_IP="${2:-}"; shift 2 ;;
    --ss-port) SS_PORT="${2:-}"; shift 2 ;;
    --ssh-port) SSH_PORT="${2:-}"; shift 2 ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }
# This script rewrites the whole firewall and the relay key. Run again over the Mullvad stage, it removes the kill switch.
if [ -e /etc/systemd/system/doxy-mv-fw.service ]; then
  echo "The Mullvad exit is set up on this server. Running this again would remove its kill switch. Nothing was changed."
  echo "To start over: sudo bash mullvad-exit.sh --remove, then run this again, then mullvad-exit.sh again."
  exit 1
fi
[[ "$HOME_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$ ]] || { echo "Give your home public IP: --home-ip A.B.C.D (find it at https://ifconfig.me from the PC)"; exit 1; }
[ -n "$SS_PORT" ] || SS_PORT=$(shuf -i 20000-60000 -n 1)
ADMIN=${SUDO_USER:-ubuntu}
KEYS=$(getent passwd "$ADMIN" | cut -d: -f6)/.ssh/authorized_keys
[ -s "$KEYS" ] || { echo "$ADMIN has no SSH key in $KEYS, and the script turns passwords off. Stop here."; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq nftables unattended-upgrades chrony curl xz-utils openssl ca-certificates >/dev/null

# ---------- 1. SSH: keys only, one user, no root ----------
cat > /etc/ssh/sshd_config.d/00-doxy.conf <<EOF
Port $SSH_PORT
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers $ADMIN
MaxAuthTries 3
LoginGraceTime 20
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
EOF
sshd -t
systemctl reload ssh 2>/dev/null || systemctl reload sshd

# ---------- 2. Kernel: a relay that never forwards for anyone else ----------
cat > /etc/sysctl.d/99-doxy.conf <<EOF
net.ipv4.ip_forward=0
net.ipv6.conf.all.forwarding=0
net.ipv4.conf.all.rp_filter=1
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.all.send_redirects=0
net.ipv6.conf.all.accept_redirects=0
net.ipv4.conf.all.accept_source_route=0
net.ipv4.tcp_syncookies=1
net.ipv4.icmp_echo_ignore_broadcasts=1
EOF
sysctl -q --system

# ---------- 3. Shadowsocks-rust, 2022 cipher, checksum-verified ----------
case "$(uname -m)" in
  x86_64) ARCH=x86_64 ;;
  aarch64) ARCH=aarch64 ;;
  *) echo "Unsupported CPU $(uname -m)"; exit 1 ;;
esac
TAG=$(curl -fsSL https://api.github.com/repos/shadowsocks/shadowsocks-rust/releases/latest | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | sed -n 1p)
[ -n "$TAG" ] || { echo "Could not read the latest release."; exit 1; }
FILE="shadowsocks-$TAG.$ARCH-unknown-linux-gnu.tar.xz"
WORK=$(mktemp -d)
curl -fsSL -o "$WORK/$FILE" "https://github.com/shadowsocks/shadowsocks-rust/releases/download/$TAG/$FILE"
curl -fsSL -o "$WORK/$FILE.sha256" "https://github.com/shadowsocks/shadowsocks-rust/releases/download/$TAG/$FILE.sha256"
( cd "$WORK" && sha256sum -c "$FILE.sha256" ) || { echo "Checksum FAILED. Not installing."; exit 1; }
tar -xJf "$WORK/$FILE" -C "$WORK" ssserver
install -m 755 "$WORK/ssserver" /usr/local/bin/ssserver
rm -rf "$WORK"

id ss >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin ss
install -d -m 750 -o root -g ss /etc/shadowsocks
KEY=$(openssl rand -base64 32)
cat > /etc/shadowsocks/config.json <<EOF
{
  "server": "::",
  "server_port": $SS_PORT,
  "method": "2022-blake3-aes-256-gcm",
  "password": "$KEY",
  "mode": "tcp_and_udp",
  "log": { "level": 0 }
}
EOF
chown root:ss /etc/shadowsocks/config.json
chmod 640 /etc/shadowsocks/config.json

cat > /etc/systemd/system/doxy-ss.service <<EOF
[Unit]
Description=Doxy Shadowsocks relay
After=network-online.target chrony.service
Wants=network-online.target

[Service]
User=ss
ExecStart=/usr/local/bin/ssserver -c /etc/shadowsocks/config.json
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
SystemCallFilter=@system-service
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now chrony doxy-ss >/dev/null 2>&1

# ---------- 4. Host firewall (nftables): default drop, home only ----------
SSH_FROM="$HOME_IP"
CUR=$(echo "${SSH_CONNECTION:-}" | awk '{print $1}')
[ -z "$CUR" ] || [ "$CUR" = "$HOME_IP" ] || SSH_FROM="$HOME_IP, $CUR"    # keep the session you are in alive
cat > /etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
flush ruleset
table inet doxy {
  chain input {
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    ct state invalid drop
    ip saddr { $SSH_FROM } tcp dport $SSH_PORT accept
    ip saddr { $HOME_IP } tcp dport $SS_PORT accept
    ip saddr { $HOME_IP } udp dport $SS_PORT accept
    ip saddr { $HOME_IP } icmp type echo-request limit rate 5/second accept
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
  }
  chain output {
    type filter hook output priority 0; policy accept;
  }
}
EOF
nft -c -f /etc/nftables.conf

# Exit relay images ship iptables rules that would fight this; turn that service off.
systemctl disable --now netfilter-persistent 2>/dev/null || true

# Safety net: undo the firewall in 3 minutes unless you stop the timer after a good test.
systemd-run --quiet --unit=doxy-fw-revert --on-active=180 /bin/sh -c 'nft flush ruleset' || true
nft -f /etc/nftables.conf
systemctl enable nftables >/dev/null 2>&1

# ---------- 4b. Logs in memory only: nothing about your traffic survives a reboot ----------
install -d /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/doxy-volatile.conf <<EOF
[Journal]
Storage=volatile
RuntimeMaxUse=16M
ForwardToSyslog=no
EOF
systemctl restart systemd-journald
rm -rf /var/log/journal
systemctl disable --now rsyslog 2>/dev/null || true

# ---------- 5. Updates, and the client file ----------
dpkg-reconfigure -f noninteractive unattended-upgrades >/dev/null 2>&1 || true

PUB=$(curl -fsS --max-time 5 https://ifconfig.me || echo "<this VM's public IP>")
umask 077
cat > /root/doxy-ss-client.txt <<EOF
server:   $PUB
port:     $SS_PORT   (tcp and udp)
cipher:   2022-blake3-aes-256-gcm
password: $KEY
EOF

echo
echo "Done. Relay on port $SS_PORT, SSH on port $SSH_PORT, both allowed from $HOME_IP only."
echo "Client details: sudo cat /root/doxy-ss-client.txt"
echo
echo "NOW TEST: open a SECOND terminal and SSH in again. If it works, confirm with:"
echo "    sudo systemctl stop doxy-fw-revert.timer"
echo "If you do nothing, the firewall opens itself again in 3 minutes (so you cannot lock yourself out)."

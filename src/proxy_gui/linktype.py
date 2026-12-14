"""The home relay > exit relay link: Shadowsocks-2022 (default) or VLESS + Reality (Xray). Both are free and open source.

Both links make the same tunnel on the home relay (ss0, 10.255.0.1, table 100), so separate and nested chain mode, the kill
switches and the live chain work the same with either. On exit relay both run as the relay user 'ss' on the same port, so
the Mullvad kill switch and the home-only firewall cover both, and no exit relay console change is needed.

Reality's handshake target is a local decoy (127.0.0.1:8443, self-signed): the relay never connects out on its own,
so the kill switch stays closed. Only your home address can reach the port, so nobody else can probe the decoy.
"""
from __future__ import annotations

import re

from . import chainmode

LINKS = ("ss", "vless")
NAMES = {"ss": "Shadowsocks-2022", "vless": "VLESS + Reality"}
CLIENT_FILE = ".doxy-vless-client"
SS_FILE = ".doxy-ss-client"             # the same, for the Shadowsocks details of a relay (HOP 2 switch)      # in the admin user's home on exit relay, then on the home relay (shredded there)
CLIENT_RE = r"^DOXYVLESS ([0-9a-f-]{36}) ([A-Za-z0-9_-]{43}) ([0-9a-f]{2,16}) ([A-Za-z0-9.-]{1,80})\s*$"

# Shared by both scripts: download Xray from its GitHub release and check the release's own SHA-256 digest.
_GET_XRAY = r'''
get_xray() {
  [ -x "$R/usr/local/bin/xray" ] && return 0
  [ -n "$R" ] && { echo "test root: no download"; return 1; }
  export DEBIAN_FRONTEND=noninteractive
  command -v unzip >/dev/null || { apt-get update -qq; apt-get install -y -qq unzip curl ca-certificates >/dev/null; }
  case "$(uname -m)" in
    x86_64) A=64 ;; aarch64) A=arm64-v8a ;; armv7l) A=arm32-v7a ;;
    *) echo "Unsupported CPU $(uname -m)"; return 1 ;;
  esac
  TAG=$(curl -fsSL https://api.github.com/repos/XTLS/Xray-core/releases/latest | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | sed -n 1p)
  [ -n "$TAG" ] || { echo "Could not read the latest Xray release."; return 1; }
  W=$(mktemp -d); F="Xray-linux-$A.zip"
  curl -fsSL -o "$W/$F" "https://github.com/XTLS/Xray-core/releases/download/$TAG/$F"
  curl -fsSL -o "$W/$F.dgst" "https://github.com/XTLS/Xray-core/releases/download/$TAG/$F.dgst"
  WANT=$(sed -n 's/^SHA2-256= *//p' "$W/$F.dgst" | tr -d '\r ' | sed -n 1p)
  GOT=$(sha256sum "$W/$F" | cut -d' ' -f1)
  [ -n "$WANT" ] && [ "$WANT" = "$GOT" ] || { echo "Checksum FAILED. Not installing."; rm -rf "$W"; return 1; }
  unzip -q -o "$W/$F" xray -d "$W"
  install -m 755 "$W/xray" /usr/local/bin/xray
  rm -rf "$W"
  echo "Xray $TAG installed (checksum ok)."
}
'''

EXITRELAY_LINK_SCRIPT = r'''#!/bin/bash
# Doxy link type on the exit relay relay. Runs as root.
#   install [sni]   install Xray (VLESS + Reality) beside Shadowsocks, same port, same user, not started
#   use vless|ss    run one link on the relay port and stop the other
#   export          put this relay's Shadowsocks client details in ~/.doxy-ss-client for a home relay to take (HOP 2 switch)
#   status
set -eu
trap '' HUP
R=${DOXY_ROOT:-}
SS=$R/etc/shadowsocks/config.json
XD=$R/etc/doxy-xray
LINK_FILE=$R/etc/doxy-link
UNIT=$R/etc/systemd/system/doxy-xray.service
SYNC=$R/usr/local/sbin/doxy-xray-sync
STARTER=$R/usr/local/sbin/doxy-link-start
WG=$R/etc/wireguard/mullvad.conf
ADMIN=${SUDO_USER:-ubuntu}
''' + _GET_XRAY + r'''
link() { cat "$LINK_FILE" 2>/dev/null || echo ss; }

case "${1:-}" in
install)
  SNI=${2:-www.microsoft.com}
  echo "$SNI" | grep -Eq '^[A-Za-z0-9.-]{1,80}$' || { echo "Bad name. Nothing changed."; exit 1; }
  [ -f "$SS" ] || { echo "No relay here (run harden-exitrelay.sh). Nothing changed."; exit 1; }
  get_xray
  install -d -m 750 -o root -g ss "$XD"
  umask 077
  if [ ! -f "$XD/keys.json" ]; then
    KEYS=$($R/usr/local/bin/xray x25519)
    PRIV=$(echo "$KEYS" | sed -n 's/^Private[ ]*[Kk]ey: *//p' | tr -d ' \r')
    PUB=$(echo "$KEYS" | sed -n -e 's/^Public key: *//p' -e 's/^Password: *//p' | tr -d ' \r' | sed -n 1p)
    UUID=$($R/usr/local/bin/xray uuid | tr -d ' \r')
    SID=$(openssl rand -hex 8)
    [ -n "$PRIV" ] && [ -n "$PUB" ] && [ -n "$UUID" ] || { echo "Could not make the keys. Nothing changed."; exit 1; }
    printf '{"uuid": "%s", "private": "%s", "public": "%s", "short_id": "%s", "sni": "%s"}\n' \
      "$UUID" "$PRIV" "$PUB" "$SID" "$SNI" > "$XD/keys.json"
  fi
  if [ ! -f "$XD/decoy.crt" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=$SNI" \
      -keyout "$XD/decoy.key" -out "$XD/decoy.crt" 2>/dev/null
  fi
  chown root:ss "$XD"/*; chmod 640 "$XD"/*

  # The Xray config is always made from the Shadowsocks one: same port, and the same Mullvad binding and DNS that
  # mullvad-exit.sh (separate) or chain mode (nested) wrote there.
  mkdir -p "$(dirname "$SYNC")"
  cat > "$SYNC" <<'SYNC_EOF'
#!/usr/bin/python3
import json, os
R = os.environ.get("DOXY_ROOT", "")
ss = json.load(open(R + "/etc/shadowsocks/config.json"))
k = json.load(open(R + "/etc/doxy-xray/keys.json"))
private = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10"]
direct = {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4" if ss.get("dns") else "AsIs"}}
if ss.get("outbound_bind_addr"):
    direct["sendThrough"] = ss["outbound_bind_addr"]
c = {
    "log": {"loglevel": "none", "access": "none", "error": "none"},
    "inbounds": [
        {"tag": "vless", "listen": "0.0.0.0", "port": int(ss["server_port"]), "protocol": "vless",
         "settings": {"clients": [{"id": k["uuid"], "flow": "xtls-rprx-vision"}], "decryption": "none"},
         "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
             "dest": "127.0.0.1:8443", "serverNames": [k["sni"]], "privateKey": k["private"], "shortIds": [k["short_id"]]}}},
        {"tag": "decoy", "listen": "127.0.0.1", "port": 8443, "protocol": "dokodemo-door",
         "settings": {"address": "127.0.0.1", "port": 9, "network": "tcp"},
         "streamSettings": {"security": "tls", "tlsSettings": {"minVersion": "1.3", "alpn": ["h2", "http/1.1"],
             "certificates": [{"certificateFile": "/etc/doxy-xray/decoy.crt", "keyFile": "/etc/doxy-xray/decoy.key"}]}}},
    ],
    "outbounds": [direct, {"tag": "block", "protocol": "blackhole"}],
    "routing": {"rules": [{"inboundTag": ["decoy"], "outboundTag": "block"},
                          {"ip": private, "outboundTag": "block"}]},
}
if ss.get("dns"):
    c["dns"] = {"servers": [ss["dns"]], "queryStrategy": "UseIPv4"}
out = R + "/etc/doxy-xray/config.json"
with open(out + ".new", "w") as f:
    json.dump(c, f, indent=2)
os.replace(out + ".new", out)
SYNC_EOF
  chmod 755 "$SYNC"

  cat > "$UNIT" <<EOF
[Unit]
Description=Doxy VLESS + Reality relay (Xray)
After=network-online.target chrony.service
Wants=network-online.target
Conflicts=doxy-ss.service

[Service]
User=ss
ExecStartPre=+/bin/sh -c '/usr/local/sbin/doxy-xray-sync && chown root:ss /etc/doxy-xray/config.json && chmod 640 /etc/doxy-xray/config.json'
ExecStart=/usr/local/bin/xray run -c /etc/doxy-xray/config.json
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
  # the same "needs the Mullvad tunnel and its kill switch" rule the Shadowsocks relay has
  if [ -f "$R/etc/systemd/system/doxy-ss.service.d/mullvad.conf" ]; then
    mkdir -p "$R/etc/systemd/system/doxy-xray.service.d"
    cp "$R/etc/systemd/system/doxy-ss.service.d/mullvad.conf" "$R/etc/systemd/system/doxy-xray.service.d/mullvad.conf"
  fi
  # the Mullvad tunnel starts the relay when it comes up: make that start whichever link is in use
  printf '#!/bin/sh\nif [ "$(cat /etc/doxy-link 2>/dev/null)" = vless ]; then exec systemctl --no-block start doxy-xray; fi\nexec systemctl --no-block start doxy-ss\n' > "$STARTER"
  chmod 755 "$STARTER"
  if [ -f "$WG" ]; then sed -i 's#systemctl --no-block start doxy-ss#/usr/local/sbin/doxy-link-start#' "$WG"; fi
  DOXY_ROOT=$R "$SYNC"
  [ -n "$R" ] || xray run -test -c "$XD/config.json" >/dev/null || { echo "Xray rejected the config. The relay is unchanged."; exit 1; }

  H=$(getent passwd "$ADMIN" | cut -d: -f6 || true); H=${R}${H:-/home/$ADMIN}
  python3 -c 'import json,sys;k=json.load(open(sys.argv[1]));print("DOXYVLESS %s %s %s %s" % (k["uuid"],k["public"],k["short_id"],k["sni"]))' \
    "$XD/keys.json" > "$H/.doxy-vless-client"
  chown "$ADMIN" "$H/.doxy-vless-client" 2>/dev/null || true; chmod 600 "$H/.doxy-vless-client"
  systemctl daemon-reload
  echo "VLESS + Reality ready on the relay port (not in use until you switch)."
  ;;
use)
  case "${2:-}" in
  vless)
    [ -f "$UNIT" ] || { echo "Xray is not set up here. Nothing changed."; exit 1; }
    echo vless > "$LINK_FILE"
    systemctl disable --now doxy-ss >/dev/null 2>&1 || true
    systemctl enable doxy-xray >/dev/null 2>&1; systemctl restart doxy-xray
    echo -n "Relay link: VLESS + Reality. service: "; systemctl is-active doxy-xray ;;
  ss)
    echo ss > "$LINK_FILE"
    systemctl disable --now doxy-xray >/dev/null 2>&1 || true
    systemctl enable doxy-ss >/dev/null 2>&1; systemctl restart doxy-ss
    echo -n "Relay link: Shadowsocks-2022. service: "; systemctl is-active doxy-ss ;;
  *) echo "use: use vless|ss"; exit 2 ;;
  esac
  ;;
export)
  # the Shadowsocks client details for a home relay that moves to this relay, readable by the admin user only
  [ -f "$SS" ] || { echo "No relay here (run harden-exitrelay.sh). Nothing changed."; exit 1; }
  H=$(getent passwd "$ADMIN" | cut -d: -f6 || true); H=${R}${H:-/home/$ADMIN}
  umask 077
  python3 -c 'import json,sys;c=json.load(open(sys.argv[1]));print("DOXYSS %d %s %s" % (int(c["server_port"]),c["method"],c["password"]))' \
    "$SS" > "$H/.doxy-ss-client"
  chown "$ADMIN" "$H/.doxy-ss-client" 2>/dev/null || true; chmod 600 "$H/.doxy-ss-client"
  echo "Relay details ready for the home relay."
  ;;
status) echo "link: $(link)" ;;
*) echo "use: install [sni] | use vless|ss | export | status"; exit 2 ;;
esac
'''

HOME_LINK_SCRIPT = r'''#!/bin/bash
# Doxy link type on the home relay. Runs as root.
#   use vless   read ~/.doxy-vless-client (from the relay), run Xray as the ss0 tunnel, stop Shadowsocks
#   use ss      back to Shadowsocks (doxy-sslocal)
#   relay IP    point the link at another relay, from ~/.doxy-ss-client (that relay's "export"); the file is shredded
#   status
# Same tunnel name, address and table as Shadowsocks, so the chain mode rules and kill switch stay as they are.
set -eu
trap '' HUP
R=${DOXY_ROOT:-}
SSCONF=$R/etc/doxy-ss/config.json
XD=$R/etc/doxy-xray
UNIT=$R/etc/systemd/system/doxy-xray.service
LINK_FILE=$R/etc/doxy-link
ADMIN=${SUDO_USER:-root}
''' + _GET_XRAY + r'''
case "${1:-} ${2:-}" in
"use vless")
  H=$(getent passwd "$ADMIN" | cut -d: -f6 || true); H=${R}${H:-/home/$ADMIN}
  IN="$H/.doxy-vless-client"
  LINE=$(cat "$IN" 2>/dev/null || true)
  shred -u "$IN" 2>/dev/null || rm -f "$IN"
  echo "$LINE" | grep -Eq '^DOXYVLESS [0-9a-f-]{36} [A-Za-z0-9_-]{43} [0-9a-f]{2,16} [A-Za-z0-9.-]{1,80}$' \
    || { echo "No valid client line from the relay. Nothing changed."; exit 1; }
  [ -f "$SSCONF" ] || { echo "Shadowsocks is not set up on this home relay (setup-ss-exit.sh). Nothing changed."; exit 1; }
  get_xray
  install -d -m 750 -o root -g doxyss "$XD"
  umask 077
  python3 - "$SSCONF" "$XD/config.json" $LINE <<'PY'
import json, sys
ss = json.load(open(sys.argv[1]))
uuid, pub, sid, sni = sys.argv[4:8]
c = {
    "log": {"loglevel": "none", "access": "none", "error": "none"},
    "inbounds": [{"tag": "tun", "protocol": "tun",
                  "settings": {"name": "ss0", "mtu": 1500, "gateway": ["10.255.0.1/24"]}}],
    "outbounds": [{"tag": "relay", "protocol": "vless",
                   "settings": {"vnext": [{"address": ss["server"], "port": int(ss["server_port"]),
                                           "users": [{"id": uuid, "flow": "xtls-rprx-vision", "encryption": "none"}]}]},
                   "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
                       "serverName": sni, "fingerprint": "chrome", "publicKey": pub, "shortId": sid}}}],
}
json.dump(c, open(sys.argv[2], "w"), indent=2)
PY
  chown root:doxyss "$XD/config.json"; chmod 640 "$XD/config.json"
  [ -n "$R" ] || xray run -test -c "$XD/config.json" >/dev/null || { echo "Xray rejected the config. Nothing changed."; exit 1; }
  cat > "$UNIT" <<'EOF'
[Unit]
Description=Doxy VLESS + Reality link to the relay (Xray tunnel ss0)
After=network-online.target wg-quick@wg0.service
Wants=network-online.target
Conflicts=doxy-sslocal.service

[Service]
User=doxyss
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
DeviceAllow=/dev/net/tun rw
ExecStart=/usr/local/bin/xray run -c /etc/doxy-xray/config.json
ExecStartPost=+/bin/sh -c 'for i in 1 2 3 4 5 6 7 8 9 10; do ip link show ss0 >/dev/null 2>&1 && break; sleep 1; done; ip route replace default dev ss0 table 100; ip rule show | grep -q "iif wg0 lookup 100" || ip rule add iif wg0 lookup 100 priority 100'
ExecStopPost=+/bin/sh -c 'ip rule del iif wg0 lookup 100 2>/dev/null; ip route flush table 100 2>/dev/null; true'
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK

[Install]
WantedBy=multi-user.target
EOF
  echo vless > "$LINK_FILE"
  systemctl daemon-reload
  systemctl disable --now doxy-sslocal >/dev/null 2>&1 || true
  systemctl enable doxy-xray >/dev/null 2>&1; systemctl restart doxy-xray
  sleep 3
  echo -n "Home relay link: VLESS + Reality. service: "; systemctl is-active doxy-xray
  ip link show ss0 >/dev/null 2>&1 && echo "PASS tunnel ss0 is up" || { echo "FAIL tunnel ss0 is not up"; exit 1; }
  ;;
"use ss")
  echo ss > "$LINK_FILE"
  systemctl disable --now doxy-xray >/dev/null 2>&1 || true
  systemctl enable doxy-sslocal >/dev/null 2>&1; systemctl restart doxy-sslocal
  echo -n "Home relay link: Shadowsocks-2022. service: "; systemctl is-active doxy-sslocal
  ;;
"relay "*)
  # HOP 2 switch: point the home relay's link at another relay (its details come from that relay's "export")
  IP=$2
  echo "$IP" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || { echo "Bad relay address. Nothing changed."; exit 1; }
  H=$(getent passwd "$ADMIN" | cut -d: -f6 || true); H=${R}${H:-/home/$ADMIN}
  IN="$H/.doxy-ss-client"
  LINE=$(cat "$IN" 2>/dev/null || true)
  shred -u "$IN" 2>/dev/null || rm -f "$IN"
  echo "$LINE" | grep -Eq '^DOXYSS [0-9]{1,5} [a-z0-9-]{3,40} [A-Za-z0-9+/=]{16,100}$' \
    || { echo "No valid relay details. Nothing changed."; exit 1; }
  [ -f "$SSCONF" ] || { echo "Shadowsocks is not set up on this home relay (setup-ss-exit.sh). Nothing changed."; exit 1; }
  python3 - "$SSCONF" "$IP" $LINE <<'PY'
import json, sys
p, ip, _, port, method, password = sys.argv[1:7]
c = json.load(open(p))
c.update(server=ip, server_port=int(port), method=method, password=password)
json.dump(c, open(p + ".new", "w"), indent=2)
PY
  chown root:doxyss "$SSCONF.new" 2>/dev/null || true; chmod 640 "$SSCONF.new"; mv "$SSCONF.new" "$SSCONF"
  if [ "$(cat "$LINK_FILE" 2>/dev/null || echo ss)" = vless ]; then
    echo "Home relay now points at relay $IP. The VLESS keys for it are set in the next steps."
  else
    systemctl restart doxy-sslocal; sleep 3
    echo -n "Home relay now points at relay $IP. link service: "; systemctl is-active doxy-sslocal
    ip link show ss0 >/dev/null 2>&1 && echo "PASS tunnel ss0 is up" || { echo "FAIL tunnel ss0 is not up"; exit 1; }
  fi
  ;;
"status "*) echo "link: $(cat "$LINK_FILE" 2>/dev/null || echo ss)" ;;
*) echo "use: use vless|ss | relay IP | status"; exit 2 ;;
esac
'''


def check_sni(name: str) -> str:
    name = name.strip() or "www.microsoft.com"
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,80}", name) or "." not in name:
        raise ValueError("The Reality name must be a plain site name, for example www.microsoft.com")
    return name


def plan(link: str, homerelay: str, relay: str, sni: str = "", ssh: str = "ssh") -> list[dict]:
    """Steps to change the link. Home relay tunnel off first: the relay takes SSH from home only."""
    if link not in LINKS:
        raise ValueError("Pick Shadowsocks or VLESS + Reality.")
    homerelay, relay = chainmode.check_login(homerelay, "Home relay"), chainmode.check_login(relay, "relay")
    remote = chainmode.remote
    if link == "ss":
        return [
            {"title": "Relay: Shadowsocks on the relay port (sudo on the relay)",
             "argv": [ssh, "-t", relay, remote(EXITRELAY_LINK_SCRIPT, "use", "ss")]},
            {"title": "Home relay: Shadowsocks tunnel (sudo on the home relay)", "argv": [ssh, "-t", homerelay, remote(HOME_LINK_SCRIPT, "use", "ss")]},
        ]
    return [
        {"title": "Relay: install VLESS + Reality (sudo on the relay)",
         "argv": [ssh, "-t", relay, remote(EXITRELAY_LINK_SCRIPT, "install", check_sni(sni))]},
        {"title": "Relay: VLESS + Reality on the relay port (sudo on the relay)",
         "argv": [ssh, "-t", relay, remote(EXITRELAY_LINK_SCRIPT, "use", "vless")]},
        {"title": "Read the relay's client keys (not shown)", "capture_secret": "vless", "argv": [ssh, relay, f"cat {CLIENT_FILE}"]},
        {"title": "Give the client keys to the home relay", "stdin_secret": "vless",
         "argv": [ssh, homerelay, f"umask 077; cat > {CLIENT_FILE}"]},
        {"title": "Home relay: VLESS + Reality tunnel (sudo on the home relay)", "argv": [ssh, "-t", homerelay, remote(HOME_LINK_SCRIPT, "use", "vless")]},
    ]


def relay_plan(homerelay: str, relay: str, ssh: str = "ssh") -> list[dict]:
    """HOP 2 switch: the home relay's link moves to another relay (already set up with harden-exitrelay.sh)."""
    homerelay, relay = chainmode.check_login(homerelay, "Home relay"), chainmode.check_login(relay, "relay")
    ip = chainmode.relay_ip(relay)
    if not ip or ":" in ip:
        raise ValueError("HOP 2 must be user@IPv4 address, for example ubuntu@203.0.113.5")
    remote = chainmode.remote
    return [
        {"title": "New relay: get its link details ready (sudo on the relay)",
         "argv": [ssh, "-t", relay, remote(EXITRELAY_LINK_SCRIPT, "export")]},
        {"title": "Read the relay's link details (not shown)", "capture_secret": "ss", "argv": [ssh, relay, f"cat {SS_FILE}"]},
        {"title": "Give them to the home relay", "stdin_secret": "ss", "argv": [ssh, homerelay, f"umask 077; cat > {SS_FILE}"]},
        {"title": "Home relay: point the link at the new relay (sudo on the home relay)",
         "argv": [ssh, "-t", homerelay, remote(HOME_LINK_SCRIPT, "relay", ip)]},
    ]


def words(text: str, link: str) -> str:
    """The chain texts name Shadowsocks; with VLESS in use they name VLESS + Reality instead."""
    if link != "vless":
        return text
    return (text.replace("(AES-256-GCM)", "(Reality TLS 1.3)").replace("Shadowsocks-2022", NAMES["vless"])
            .replace("Shadowsocks", "VLESS"))


def label(cfg) -> str:
    return NAMES.get(chainmode.load_settings(cfg).get("link", "ss"), NAMES["ss"])

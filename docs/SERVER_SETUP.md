# Set up your own server

Doxy is only the app on your computer. It comes with **no server, no account and no key**. Until you add a server of
your own, your traffic goes straight out as if Doxy were not there.

These steps have not been run end to end with Doxy. If one fails, check the official project's instructions, linked
under each option.

## What you need

- A Linux server with a public IP address (a small rented VPS with Ubuntu or Debian is enough).
- Permission to log in to it with SSH and use `sudo`.
- The port opened in the provider's firewall (and in `ufw`, if you use it).

Replace every `YOUR_...` below with your own value. Never post your keys, IDs or links anywhere.

Pick **one** of the three options.

## Option A: Shadowsocks (shortest)

On the server:

```
sudo apt update && sudo apt install shadowsocks-libev
openssl rand -base64 24        # this is your password: copy it
sudo nano /etc/shadowsocks-libev/config.json
```

Put this in the file:

```json
{
  "server": ["::0", "0.0.0.0"],
  "server_port": 8388,
  "password": "YOUR_PASSWORD",
  "method": "chacha20-ietf-poly1305",
  "mode": "tcp_and_udp"
}
```

```
sudo systemctl restart shadowsocks-libev
sudo systemctl status shadowsocks-libev
```

Open port 8388, TCP and UDP.

**In Doxy:** Route tab, **Add hop**, Protocol **Shadowsocks**, Server = your server's IP, Port `8388`, Cipher
`chacha20-ietf-poly1305`, Key = your password.

Official project: <https://github.com/shadowsocks/shadowsocks-libev>

## Option B: V2Ray style (VLESS with REALITY)

Uses Xray-core. Harder to spot and block than plain Shadowsocks.

On the server:

```
sudo bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
xray uuid               # YOUR_UUID
xray x25519             # a private key (stays on the server) and its public key (goes in the link)
openssl rand -hex 8     # YOUR_SHORT_ID
sudo nano /usr/local/etc/xray/config.json
```

That first command downloads a script and runs it as root. Read it first if you want to know what it does.

`xray x25519` labels the two lines. The private one goes in the file below. The other one (labelled public key, or
password in newer versions) goes in the link. `YOUR_SITE` is a well known HTTPS website that supports TLS 1.3, which
your server imitates.

```json
{
  "inbounds": [{
    "port": 443,
    "protocol": "vless",
    "settings": {
      "clients": [{ "id": "YOUR_UUID", "flow": "xtls-rprx-vision" }],
      "decryption": "none"
    },
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {
        "dest": "YOUR_SITE:443",
        "serverNames": ["YOUR_SITE"],
        "privateKey": "YOUR_PRIVATE_KEY",
        "shortIds": ["YOUR_SHORT_ID"]
      }
    }
  }],
  "outbounds": [{ "protocol": "freedom" }]
}
```

```
sudo systemctl restart xray
sudo systemctl status xray
```

Open TCP port 443. Then write your link on one line:

```
vless://YOUR_UUID@YOUR_SERVER_IP:443?security=reality&pbk=YOUR_PUBLIC_KEY&sid=YOUR_SHORT_ID&sni=YOUR_SITE&flow=xtls-rprx-vision&type=tcp#MyServer
```

**In Doxy:** Route tab, **Paste V2Ray link**.

Official project: <https://github.com/XTLS/Xray-install> and <https://github.com/XTLS/REALITY>

## Option C: WireGuard

On the server:

```
sudo apt update && sudo apt install wireguard iptables
wg genkey | tee server.key | wg pubkey > server.pub
wg genkey | tee client.key | wg pubkey > client.pub
ip route show default        # the word after "dev" is YOUR_NETWORK_CARD
sudo nano /etc/wireguard/wg0.conf
```

Server file (`cat server.key` and `cat client.pub` show the values):

```ini
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = YOUR_SERVER_PRIVATE_KEY
PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -I FORWARD -i wg0 -j ACCEPT; iptables -I FORWARD -o wg0 -j ACCEPT; iptables -t nat -A POSTROUTING -o YOUR_NETWORK_CARD -j MASQUERADE
PostDown = iptables -D FORWARD -i wg0 -j ACCEPT; iptables -D FORWARD -o wg0 -j ACCEPT; iptables -t nat -D POSTROUTING -o YOUR_NETWORK_CARD -j MASQUERADE

[Peer]
PublicKey = YOUR_CLIENT_PUBLIC_KEY
AllowedIPs = 10.8.0.2/32
```

```
sudo systemctl enable --now wg-quick@wg0
```

Open UDP port 51820. Make a file called `client.conf` on your computer:

```ini
[Interface]
PrivateKey = YOUR_CLIENT_PRIVATE_KEY
Address = 10.8.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = YOUR_SERVER_PUBLIC_KEY
Endpoint = YOUR_SERVER_IP:51820
AllowedIPs = 0.0.0.0/0
```

**In Doxy:** Route tab, **Import WireGuard file**. Delete `client.conf` afterwards, because it holds your key.

Official project: <https://www.wireguard.com/quickstart/>

## After adding it

1. Press **Use** on your server, then **Apply and restart core**.
2. Turn **System proxy** on.
3. Press **Run full check**. The exit address shown should be your server's, not your home address.

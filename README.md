# Doxy
Dynamic-Proxy
Developed by the Doxy authors.

A small private proxy app for **Windows 11** / **Linux**. It runs the [mihomo](https://github.com/MetaCubeX/mihomo)
proxy core with servers you add yourself, and shows what your connection is really doing.

Written in Python with tkinter. No Python packages to install.

## Quick start

**Chain mode (new):** home relay > relay > Mullvad, Separate or Nested (the relay sees only Mullvad ciphertext), Shadowsocks-2022 or VLESS + Reality link, relay switch with Auto pick. See **[Chain mode](docs/NESTED_CHAIN.md)**.

**Doxy comes with no server.** You need your own: follow **[Set up your own server](docs/SERVER_SETUP.md)**, or use a
link or WireGuard file from someone you trust (they can see where your traffic goes).

1. **Install Python 3.12 or newer**, with tkinter.
   - Windows: [python.org](https://www.python.org/downloads/), with "tcl/tk" ticked.
   - Debian, Ubuntu, Debian-based Linux: `sudo apt install python3 python3-tk`
2. **Install [Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev).** Doxy uses the mihomo core inside it.
3. **[Download Doxy](https://github.com/noprivacynofreedom/doxy/releases/latest)** (Windows zip or Linux tar.gz), unpack it and install it.
   - Windows: double-click `Install.cmd`
   - Linux: `sh install.sh`
4. **Open Doxy**, go to the **Route** tab, press **Create my setup**.
5. **Add your server**, in the **Hop chain** card:
   - V2Ray: **Paste V2Ray link** (`vmess://` or `vless://`)
   - WireGuard: **Import WireGuard file**
   - Shadowsocks, SOCKS5, SSH: **Add hop**
6. Press **Use** on your server, then **Apply and restart core**.
7. Turn **System proxy** on, then press **Run full check** on the **Overview** tab.

Until you pick a server the route is DIRECT, which hides nothing.

## What it does

- **Routes:** add servers (Shadowsocks, V2Ray VMess and VLESS, WireGuard, SOCKS5, SSH), paste a `vmess://` or `vless://` share link, chain one through another, pick which one is in use.
- **A live map** of the path your traffic takes. A step is only shown as safe when it has been checked.
- **Leak tests:** exit address, DNS, IPv6 and a UDP / WebRTC test.
- **System proxy switch**, route rules, direct rules and open-connection list.
- **Mullvad controls**, if the Mullvad app is installed.

## Windows and Linux

| | Windows 11 | Linux |
|---|---|---|
| Routes, hop chains, map, leak tests | yes | yes |
| System proxy switch | yes | GNOME, Cinnamon, Budgie, Unity. Elsewhere set `127.0.0.1:7897` by hand |
| Tray icon, per-program VPN exceptions | yes | no |
| Saved keys | encrypted for your Windows account (DPAPI) | protected by file permissions only |
| TUN mode (captures every program) | needs a separate service that is not included | no |

## Without Clash Verge Rev

Take [mihomo](https://github.com/MetaCubeX/mihomo/releases), rename it to `mihomo.exe` (Windows) or `mihomo` (Linux)
and put it in Doxy's folder after installing: `%LOCALAPPDATA%\Programs\Doxy` on Windows, `~/.local/share/doxy` on
Linux (then `chmod +x` it).

## Limits

- Without TUN mode, only programs that follow the system proxy use Doxy. Games and some apps do not.
- No app can promise there are no leaks. Run the tests, and check your browser at
  [browserleaks.com/webrtc](https://browserleaks.com/webrtc).
- The `data` folder holds your keys and logs (which list sites you visited). Never share or commit it.

## Settings

Optional `config.json` next to the app. Everything has a working default; unknown names are rejected.

| Name | Use |
|---|---|
| `core_path` | where the mihomo program is, if Doxy does not find it |
| `clash_mixed_port` | local proxy port (default 7897) |
| `allowed_dns` | DNS server addresses the DNS leak test accepts |
| `router_ip` | your router, for the router check |
| `homerelay_host`, `homerelay_user` | optional: a home relay device of your own reached over SSH |

## Build from source

```
python src/build.py              # dist/Doxy.pyzw
cd src && python -m unittest discover -s tests
python tools/make_release.py     # dist/release/ : the Windows zip and the Linux tar.gz
```

The release script stops if a download would contain addresses or names from the builder's own settings.

## Not affiliated

Doxy is not affiliated with mihomo, Clash Verge, Mullvad or Cloudflare. None of them is bundled. Released under the
[MIT licence](LICENSE), without warranty.

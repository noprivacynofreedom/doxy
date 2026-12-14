DOXY
====
A small private proxy app for Windows 11 and Linux. It runs the mihomo proxy core with servers you add
yourself, and shows what your connection is really doing.

Nothing in this download is set up for anyone's servers: you add your own. How to make one:
https://github.com/noprivacynofreedom/doxy/blob/main/docs/SERVER_SETUP.md


You need these two first
------------------------
1. Python 3.12 or newer, with tkinter.
     Windows: install from https://www.python.org/downloads/ and keep "tcl/tk" ticked.
     Debian, Ubuntu, Debian-based Linux:  sudo apt install python3 python3-tk
     Fedora:  sudo dnf install python3 python3-tkinter
     Arch:    sudo pacman -S python tk
2. The mihomo proxy core (not included). Either:
     - install Clash Verge Rev (Doxy finds its core by itself), or
     - download mihomo from https://github.com/MetaCubeX/mihomo/releases , unpack it, rename the program to
       mihomo.exe (Windows) or mihomo (Linux), and put it in Doxy's folder after installing.
       On Linux also run:  chmod +x ~/.local/share/doxy/mihomo


Install
-------
Windows: unzip everything, then double-click  Install.cmd
         (If Windows warns about an unknown publisher, that is because the file is not signed.)
         Doxy goes to %LOCALAPPDATA%\Programs\Doxy and gets a Desktop shortcut.

Linux:   unpack, open a terminal in the folder, run:  sh install.sh
         Doxy goes to ~/.local/share/doxy and appears in your applications menu.


First start
-----------
1. Open Doxy. Go to the Route tab and press "Create my setup".
2. In the Hop chain card: press "Paste V2Ray link" (vmess:// or vless://), "Import WireGuard file",
   or "Add hop" (Shadowsocks, SOCKS5, SSH).
3. Press "Use" on your server, then "Apply and restart core". Turn the system proxy on from the Overview screen.
4. Press "Run full check" and look at the leak tests under Diagnostics.

Until you pick a server the route is DIRECT: nothing is hidden.


What is different on Linux
--------------------------
- The system proxy switch works on GNOME-style desktops (GNOME, Cinnamon, Budgie, Unity). On KDE and others,
  set the proxy yourself: HTTP, HTTPS and SOCKS at 127.0.0.1, port 7897.
- No tray icon and no per-program VPN exceptions.
- Saved keys are protected by file permissions only (readable by your user), not encrypted.
- TUN mode is not available.


Please know
-----------
- This download does not include TUN mode (the Windows service that captures every program). Only programs
  that follow the system proxy go through Doxy. Games and some apps ignore it and use your normal connection.
- Doxy cannot promise there are no leaks. Use its tests, and a browser test such as https://browserleaks.com/webrtc
- The data folder next to the app holds your keys and logs (which list sites you visited). Never share it.
- MIT licence, without warranty.


Remove
------
Quit Doxy, then delete its folder (see Install) and the shortcut or menu entry
(~/.local/share/applications/doxy.desktop on Linux).

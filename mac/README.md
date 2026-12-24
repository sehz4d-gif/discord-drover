# discord-drover for macOS

A small macOS counterpart of Discord Drover's **Direct mode**: it helps Discord voice and video connect on networks where chat works but calls (UDP) are blocked. No VPN, no proxy, and Discord itself is not modified.

The Windows version is a DLL loaded into Discord. The Mac app does not allow that, so this is a separate program written from scratch. It does not include the proxy feature or `drover-packet.bin`.

> **It is not a VPN.** It does not hide your IP address or add encryption, it only helps voice and video connect. It may not work on every network, and you are responsible for following the rules that apply where you are.

## Install

You need Apple's command line tools (`xcode-select --install`). There is no prebuilt download: the installer compiles the source on your Mac.

```bash
git clone <URL of this repository>
cd discord-drover/mac
./install.sh
```

Then, each time:

1. Turn off any VPN and quit Discord (Cmd+Q).
2. Open `Start.command` and enter your Mac password.
3. When it says `READY`, open Discord and join a voice channel. Keep the window open, and press Ctrl+C to stop.

To start it at every boot instead, install with `./install.sh --autostart`.

`./uninstall.sh` stops it and removes everything.

## How it works

1. A temporary `pf` rule sends Discord's voice and video traffic to a virtual network interface (`utun`).
2. For each new connection, the program sends two 1-byte packets, waits 50 ms, and then passes the real traffic through unchanged.
3. When it stops, the rule is removed. Nothing in `/etc` is edited, and a reboot also clears it.

The rule matches addresses and ports, not the app: UDP to ports 19294-19344 on any address, and to ports 50000-65535 in `104.29.128.0/17`, `66.22.192.0/18` and `34.0.0.0/16`. Other programs using the same ones pass through it too. If Discord moves its voice and video servers, this list needs an update.

## Security

Changing network rules needs administrator rights, so the design keeps that part small:

- **Packets are never handled as root.** The root process only sets up and cleans up. A separate process, running as `nobody` in an empty `chroot` and unable to start programs, handles all traffic.
- **Root only runs a root-owned file.** The program is installed in `/Library/PrivilegedHelperTools`, where other programs on your account cannot replace it. `Start.command` runs only that copy.
- **No shell, no configuration input.** System tools are called by absolute path with a fixed environment, and the program takes no options as root.
- **Your firewall is respected.** Rules live in their own `pf` anchor. If your `pf` setup is customised and lacks macOS's default anchor, the program stops instead of changing it.
- **Nothing is collected.** It opens no listening service, contacts only the servers Discord is already contacting, and does not log your connections.

If it is killed with `kill -9`, the rule can stay behind and block voice and video until you start it again, run `./uninstall.sh`, or reboot.

## Tests

```bash
make test
```

This runs the packet handling under address and undefined-behaviour sanitizers, including malformed and random packets. It needs Python 3.10 or newer, but not root. It does not cover the `pf` and `utun` setup.

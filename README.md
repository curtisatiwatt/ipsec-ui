<div align="center">

# ipsec-ui

**An IPsec VPN server with a web panel, in one container.**<br>
iPhones, Macs and Windows PCs connect with the VPN client they already have. Routers bring whole networks along.

[![CI](https://github.com/curtisatiwatt/ipsec-ui/actions/workflows/ci.yml/badge.svg)](https://github.com/curtisatiwatt/ipsec-ui/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/curtisatiwatt/ipsec-ui?color=6741d9)](https://github.com/curtisatiwatt/ipsec-ui/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-6741d9)](LICENSE)
![Platforms](https://img.shields.io/badge/linux-amd64%20%7C%20arm64-6741d9)

**English** · [简体中文](README.zh-CN.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview.png" alt="The overview page on a computer, and the setup page of a new iPhone" width="900">
</picture>

</div>

## What it does

- **Nothing to install on most devices.** IKEv2 is built into iOS, iPadOS, macOS and Windows. Android uses the free strongSwan app.
- **A device is set up in a minute.** Add it, scan the QR code, install the profile. Computers and routers get a ready-made script or a list of values to copy.
- **Whole networks, not just devices.** Site-to-site tunnels for offices, vans and machines, with step-by-step values for OpenWrt and InHand routers.
- **Old routers too.** L2TP/IPsec for everything that cannot do IKEv2, with a field-by-field guide for Teltonika.
- **Every device keeps its address**, so you can always find the camera at `10.86.1.23`.
- **You decide what goes through the VPN.** Everything, as with most VPNs, or only the traffic for your own networks. [One click](#full-or-split-tunnel) for all devices, or different for a single one.
- **Extra networks behind the server**, your own DNS servers, devices kept apart: all of it a switch in the panel.
- **Lock a lost phone out with one click.** Its connection is closed at once, everyone else stays connected.
- **A panel for people**: English and Chinese, light and dark, made for phones as well, with a second role for colleagues who only look after people's devices.
- **Small and contained.** A 30 MB download, about 60 MB of memory, no privileged mode, no host network, nothing changed on your server.

**Why IPsec, when there is WireGuard?** If you can install an app on every device, WireGuard is simpler. IPsec is for all the others: devices that should work with what is built in, and routers, firewalls and industrial equipment that speak nothing else.

## Quick start

You need a Linux server with [Docker](https://docs.docker.com/engine/install/) and a public IPv4 address (or a router that forwards two ports). One line:

```bash
mkdir -p ~/ipsec-ui && cd ~/ipsec-ui && curl -fsSLO --retry 5 https://raw.githubusercontent.com/curtisatiwatt/ipsec-ui/main/compose.yaml && docker compose up -d --wait; docker compose logs
```

(With `sudo` in front of both `docker` if your user may not use Docker.) The last lines show the panel's first password. Then:

1. Open **`https://your-server:9500`**. The browser warns about the certificate, because your server made it itself. Continue.
2. Log in as `admin` and answer two questions: how devices reach the server, and what should go through the VPN.
3. Add a device. For a phone, create the QR code on the device's page, scan it with the phone's camera and follow the steps.

> [!TIP]
> Use a domain name for the server's address if you have one. When the server moves, you change one DNS record and every device keeps working.

## Ports

| Port | Open it for | What it is |
|---|---|---|
| **UDP 500** | everyone | IPsec: key exchange |
| **UDP 4500** | everyone | IPsec: the encrypted traffic |
| **TCP 9500** | yourself, if you can | the panel |

- **Cloud servers**: allow them in your provider's firewall (security group, security list, network firewall). On the server itself Docker opens them, also past `ufw`.
- **At home**: forward UDP 500 and UDP 4500 in your router to the server.
- **Not needed**: UDP 1701 (L2TP is only accepted inside IPsec) and the protocols ESP and AH.
- The panel can use another port, or be hidden from the internet: see [Settings](#settings). Through the VPN it is always at `https://10.86.1.1:9500`.

UDP 500 and 4500 are fixed by the IPsec standard, so there can only be one IPsec server per address. If one already runs on this machine, stop it first.

## Addresses

All addresses come from one range, `10.86.0.0/16`:

| Range | For |
|---|---|
| `10.86.0.0/24` | the container's Docker network |
| `10.86.1.0/24` | IKEv2 devices, the server itself is `10.86.1.1` |
| `10.86.2.0/24` | L2TP devices |

It was picked because the usual suspects are somewhere else:

| Range | Used by |
|---|---|
| `192.168.0.0/16`, `10.0.0.0/24`, `10.1.x.x` | home and office networks |
| `172.16.0.0/12`, `192.168.0.0/16` | Docker |
| `10.8.0.0/24` | OpenVPN, wg-easy |
| `10.13.13.0/24`, `10.66.66.0/24` | linuxserver/wireguard, wireguard-install |
| `192.168.42.0/24`, `192.168.43.0/24` | hwdsl2/ipsec-vpn-server |
| `100.64.0.0/10` | Tailscale |
| `10.42.0.0/15`, `10.96.0.0/12`, `10.244.0.0/16` | k3s and Kubernetes |
| `10.88.0.0/16`, `10.89.0.0/16` | Podman |
| `10.0.0.0/16`, `172.31.0.0/16`, `10.128.0.0/9` | default networks of Azure and Oracle, AWS, Google Cloud |

Is `10.86` taken in your network after all? Set `VPN_PREFIX` **before** you add devices, because their addresses change with it. The server moves along: with `10.87` it is `10.87.1.1`.

## Connecting devices

Every device has its own page in the panel, with the files and the steps for its system.

| Device | Client | Setup |
|---|---|---|
| iPhone, iPad, Mac | built in | profile (`.mobileconfig`), by QR code or download |
| Windows 10, 11 | built in | script (`.cmd`): double-click, done |
| Android | free [strongSwan app](https://play.google.com/store/apps/details?id=org.strongswan.android) | profile (`.sswan`), by QR code or download |
| Linux | strongSwan or NetworkManager | shell script |
| Router with a network behind it | IKEv2 site-to-site | values to copy, script for OpenWrt |
| Router without IKEv2 | L2TP/IPsec | values to copy |

Tried with macOS 15, Windows Server 2025 and 2022 (the siblings of Windows 11 and 10), Android 15, Debian 13, Ubuntu 24.04, Fedora 45, and OpenWrt 24.10 and 25.12.

<table>
<tr>
<td width="50%"><img src="docs/images/device.png" alt="The page of a device: login, steps for each system, QR code"></td>
<td width="50%"><img src="docs/images/router.png" alt="The page of a site-to-site router: the values to enter in it"></td>
</tr>
<tr>
<td><img src="docs/images/devices.png" alt="The list of devices"></td>
<td><img src="docs/images/settings.png" alt="The settings: split or full tunnel, networks, DNS, L2TP"></td>
</tr>
</table>

<div align="center">
<img src="docs/images/phone.png" alt="Overview, device list and setup page on a phone" width="820">
</div>

## Full or split tunnel

| | What goes through the VPN | Good for |
|---|---|---|
| **Everything** (full tunnel, the default) | all internet traffic, and your networks | public Wi-Fi, the address of your server towards websites |
| **Only the VPN itself** (split tunnel) | your networks and the other devices | reaching the office or the cameras, while everything else stays as fast as before |

<div align="center">
<img src="docs/images/switch.png" alt="The switch on the overview page and the choice on the page of a device" width="640">
</div>

- **For all devices**: one click on the overview page.
- **For one device**: on its page. The phone sends everything, the office PC only what is meant for the office.
- **Before the first start**: `VPN_MODE=split` in `.env`.
- **On the command line**: `docker exec ipsec-ui vpn mode split`, for one device `docker exec ipsec-ui vpn mode split office-pc`.

Devices follow the next time they connect. After a change to the split tunnel, those that still send everything through the VPN are disconnected, because their internet access would stop otherwise.

## Settings

Most of it is in the panel. A few things have to be known before the container starts. They go into a file named `.env` next to `compose.yaml`; run `docker compose up -d` after a change.

| Variable | Default | What it does |
|---|---|---|
| `VPN_HOST` | asked in the panel | the domain name or IPv4 address devices connect to |
| `ADMIN_PASSWORD` | random, see the log | first password of `admin`, at least 10 characters, in single quotes; no effect later on |
| `VPN_MODE` | `full` | what devices send through the VPN: `full` or `split`; no effect after the first start, see [above](#full-or-split-tunnel) |
| `PANEL_PORT` | `9500` | port of the panel; `127.0.0.1:9500` hides it from the internet |
| `VPN_PREFIX` | `10.86` | the first two numbers of all VPN addresses: `10.x`, `172.16` to `172.31` or `192.168` |
| `BEHIND_PROXY` | | `1` if a reverse proxy does HTTPS for the panel |
| `PANEL_CERT`, `PANEL_KEY` | | your own certificate for the panel: paths inside the container |
| `TZ` | `UTC` | time zone of the log |

<details>
<summary><b>The panel behind a reverse proxy</b> (Caddy, nginx, Traefik)</summary>

<br>In `.env`:

```ini
BEHIND_PROXY=1
PANEL_PORT=127.0.0.1:9500
```

The panel now speaks plain HTTP on that port, for the proxy only. For Caddy this is all it takes:

```
vpn-panel.example.com {
    reverse_proxy 127.0.0.1:9500
}
```

Other proxies have to pass on the headers `Host` and `X-Forwarded-For`. A proxy can only carry the panel; UDP 500 and 4500 go straight to the container.

**Is the proxy a container, too?** Then it cannot reach `127.0.0.1` of the server. Keep the two lines above, connect ipsec-ui to the proxy's network with a `compose.override.yaml`, and let the proxy forward to `ipsec-ui:9500`:

```yaml
services:
  ipsec-ui:
    networks: [vpn, proxy]

networks:
  proxy:
    external: true          # called "proxy" here: put in the name of your proxy's network
```

With a full tunnel, devices in the VPN can then reach the other containers in that network.
</details>

<details>
<summary><b>The panel only through the VPN</b></summary>

<br>Connect one device first. Then put `PANEL_PORT=127.0.0.1:9500` into `.env` and run `docker compose up -d`. The panel is now at `https://10.86.1.1:9500` for devices in the VPN, and nowhere else. If you ever lock yourself out, `ssh -L 9500:127.0.0.1:9500 your-server` brings it to `https://localhost:9500`.

QR codes and setup links stop working from outside then, so download the files in the panel instead.
</details>

<details>
<summary><b>Your own certificate for the panel</b></summary>

<br>Mount it with a `compose.override.yaml`:

```yaml
services:
  ipsec-ui:
    volumes:
      - /etc/letsencrypt:/certs:ro
```

and name the files in `.env`:

```ini
PANEL_CERT=/certs/live/vpn.example.com/fullchain.pem
PANEL_KEY=/certs/live/vpn.example.com/privkey.pem
```

Renewed files are picked up within an hour. The VPN itself keeps using its own certificate authority, which devices get with their profile.
</details>

## Everyday tasks

```bash
docker compose pull && docker compose up -d       # update
docker compose logs -f                            # watch a device connect, or fail to
docker exec ipsec-ui vpn status                   # who is connected
docker exec ipsec-ui vpn add alice-iphone         # everything also works on the command line
docker exec ipsec-ui vpn add warehouse --site 192.168.50.0/24
docker exec -it ipsec-ui vpn panel-password       # forgot the panel's password
```

- **Backup**: copy the directory with `compose.yaml`, `.env` and `data/`, for example with `sudo cp -a ~/ipsec-ui ~/ipsec-ui-backup`. That is all there is. It contains private keys and passwords, so `data/` belongs to root: keep the copy just as safe.
- **Move to another server**: put the copy there, run `docker compose up -d` and change the DNS record.
- **Updates**: the image is rebuilt every week with the security fixes of Alpine Linux. Your data stays compatible. `compose.yaml` stays on version 1: should there ever be a version 2 that needs your attention, it does not come by itself.
- **Uninstall**: `docker compose down --rmi all`, then `sudo rm -r ~/ipsec-ui`. Nothing else was changed on your server.

## Security

- **IKEv2 devices** use AES-256-GCM or ChaCha20-Poly1305 with SHA-2 and modern key exchange. The server proves itself with a certificate before a device sends anything, and every device has its own random password.
- **Site-to-site routers** have a key each. Nobody can pose as one of them with another key.
- **Nothing leaves in clear.** What is meant for a device goes through its tunnel or not at all, also in the moment it loses its connection.
- **Devices reach what you chose, and nothing else.** With a split tunnel that is each other, the panel and the networks you added, not the other services of the server. With a full tunnel it is all the server itself can reach, except for the address where a cloud keeps the server's credentials.
- **L2TP/IPsec** is there for old equipment. It relies on one shared key and weaker algorithms. If you have no such router, switch it off in the settings.
- **The panel** runs as an ordinary user without any rights to the network. A small program next to it accepts a fixed list of commands and checks every value. Logins are throttled, passwords are stored with scrypt. Only administrators decide where traffic goes.
- **The container** gets one additional right, `NET_ADMIN`, and that only for its own network. Its file system is read-only. All software in it comes from Alpine's signed packages.
- **Mind the `data` directory.** Device passwords are in there in plain text, because the login method that all systems have built in (MSCHAPv2) requires that. It is readable by root only; treat backups the same way.

Found a hole? Please [report it privately](SECURITY.md).

## Limits

- IPv4 only, inside the tunnel and out. With a full tunnel, whatever a device reaches over IPv6 goes past the VPN. The Android app blocks it instead. That is part of its profile, so import a new one after a change between full and split tunnel.
- 190 devices per server, plus any number of site-to-site routers. One login is one device: a second connection with the same login replaces the first.
- Only one L2TP device behind the same public address. That is how L2TP/IPsec works; IKEv2 has no such limit.
- L2TP needs kernel modules that small cloud kernels leave out. The panel tells you if that is the case. IKEv2 and site-to-site work anyway.
- A change in the panel reaches a device the next time it connects. Only a new server address, VPN name or password means installing the profile or running the script again.
- Windows takes about 30 networks from the server. If you have more, the log names those that did not fit.
- Linux servers only. Docker Desktop on a Mac or on Windows is fine for a look at the panel, not for a VPN server.

## Troubleshooting

<details>
<summary><b>“address already in use” at the start</b></summary>

<br>Another program has UDP 500 or 4500, usually strongSwan or Libreswan. `sudo ss -ulpn | grep -E ':(500|4500) '` shows which. Stop it and disable it, for example with `sudo systemctl disable --now strongswan strongswan-starter`.
</details>

<details>
<summary><b>“Pool overlaps with other one on this address space”</b></summary>

<br>Another Docker network already uses `10.86.0.0/24`. Set `VPN_PREFIX` in `.env` to something else, for example `10.87`.
</details>

<details>
<summary><b>A device does not connect</b></summary>

<br>Run `docker compose logs -f` (or open Logs in the panel) and connect again.

- **Nothing shows up**: the packets do not arrive. Check UDP 500 and 4500 in your provider's firewall or your router. Some guest and hotel networks block IPsec; try mobile data to compare.
- **“no EAP key found” or “EAP method failed”**: wrong name or password, or the device is disabled.
- **“no proposal chosen”**: the router offers only outdated encryption. Choose AES-256, SHA-256 and DH group 14 in it.
- **iPhone or Mac: “authentication failed”** after the server's address was changed: install the new profile.
- **Windows: error 13801, 13868 or 809**: the certificate is missing, the encryption settings do not match, or the ports are blocked. The script from the panel takes care of the first two.
- **Windows refuses to run the script**: right-click it, choose Properties and tick Unblock.
</details>

<details>
<summary><b>Connected, but nothing is reachable</b></summary>

<br>

- Is the network you want to reach under Settings → Other networks behind this server?
- Is it the server itself, for example for SSH? Add `10.86.0.1/32` there. In the VPN, `10.86.1.1` is only the panel.
- Does the network you are in use the same addresses as the one you want to reach? Two networks with `192.168.1.0/24` cannot see each other. Change one of them.
- Devices in the server's own network need no route back: they see the traffic coming from the server.
- Behind a site-to-site router: allow traffic between the VPN and the LAN in its firewall, without NAT.
</details>

<details>
<summary><b>L2TP is “unavailable”</b></summary>

<br>The kernel has no L2TP support at hand. Try `sudo modprobe l2tp_ppp`. If that does not find the module, `sudo apt install linux-modules-extra-$(uname -r)` adds it on Ubuntu. Then `docker compose restart`.
</details>

## How it works

```mermaid
flowchart LR
    phone[iPhone, Mac, Windows, Android] -- "IKEv2" --> charon
    site[Router with a network] -- "IKEv2 site-to-site" --> charon
    old[Old router] -- "L2TP inside IPsec" --> charon
    you[Your browser] -- "HTTPS 9500" --> panel
    subgraph container [Container ipsec-ui]
        charon[strongSwan] --> xl2tpd[xl2tpd + pppd]
        panel["Panel<br>nginx, Flask<br>unprivileged"] -- "fixed commands,<br>unix socket" --> agent["Agent<br>root"]
        agent -- "VICI" --> charon
        agent --> xl2tpd
        agent --> firewall[iptables]
        agent --- data[(data/)]
    end
```

The agent keeps the whole configuration in one file, `data/config.json`, and derives everything else from it: strongSwan gets its connections and keys over its own API, the firewall rules are replaced in one step. That is why a change in the panel applies at once and disconnects nobody who can stay. Devices learn from the server what goes through the VPN whenever they connect. Windows pays no attention to that part of IKEv2, but asks with a DHCP message instead, and the agent answers it.

## Development

Contributions are welcome, new languages in particular: see [CONTRIBUTING.md](CONTRIBUTING.md). The end-to-end test starts the real container and connects real clients to it, behind NAT, over L2TP, site to site, and checks who can reach whom:

```bash
python3 tests/e2e/run.py
```

[Another one](.github/workflows/clients.yml) opens the files from the panel on a real Windows and a real Android.

## Licence

[MIT](LICENSE). The image contains [strongSwan](https://www.strongswan.org), [xl2tpd](https://github.com/xelerance/xl2tpd), [ppp](https://ppp.samba.org), [nginx](https://nginx.org), [Flask](https://flask.palletsprojects.com) and [libqrencode](https://fukuchi.org/works/qrencode/) as packaged by [Alpine Linux](https://alpinelinux.org), and [Tabler](https://tabler.io), each under its own licence. This project is not affiliated with any of them.

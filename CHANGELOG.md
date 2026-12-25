# Changelog

Versions follow [semantic versioning](https://semver.org): a new major version if you have to do something when updating.

## 1.2.1 - 2026-12-25

- **The first password is always there when the installation is done.** The container called itself healthy a moment before the panel was ready. On a slow machine, the line from the README could end without showing the password
- The line from the README tries the download again when GitHub does not answer at first

## 1.2.0 - 2026-12-25

A review of 1.1.0 found some holes and rough edges. Please update.

Security:

- **Devices no longer reach the server underneath.** All of its services were open to them at `10.86.0.1`, even with a split tunnel. If you need that, for SSH for example, add `10.86.0.1/32` under Settings → Other networks behind this server
- **Nor its cloud credentials.** With a full tunnel, devices could read what cloud providers tell a server about itself at `169.254.169.254`
- A device with a tunnel setting of its own left it behind when it was deleted, and the next device with the same address got it
- Data for a site-to-site router that was disabled could leave the server without encryption
- Setup links end with the password they were made for, also when it is changed on the command line. Before, a link that had got into the wrong hands showed the new password
- With `BEHIND_PROXY=1`, devices in the VPN could get around the limit for failed logins
- Panel users who are not administrators look after people's devices. Site-to-site routers, and what goes through the VPN, are up to administrators now
- Logging out also ends copies of the login cookie

Better:

- **From full to split tunnel without a dead end.** Devices that still sent everything through the VPN had no internet access until they reconnected. Now they are disconnected, and get the new setting with the next connection
- Every L2TP router gets the name servers that go with its own tunnel setting
- The panel comes back by itself when its web server crashes
- Everything fits on small screens, also with long device names, and the numbers in the traffic chart stay when you tap on it
- `compose.yaml` stays on version 1 of the image and takes fewer rights. The one you have keeps working; to get the new one, repeat the line from the README
- The README explains how to use a reverse proxy that runs in a container, too

## 1.1.0 - 2026-12-25

Tried on real Windows, macOS and Android systems, and better for it.

- **All traffic goes through the VPN by default**, as with most VPN servers. One click on the overview page changes that for everybody, and every device can differ. Servers that are already set up keep what they have. Also as `VPN_MODE` in `.env` and as `vpn mode` on the command line
- **Windows: double-click, done.** The file for a PC now runs with the settings of a new PC, and it saves the user name and the password
- **Windows: set up once.** A new network or the switch between full and split tunnel only takes a new connection, as on phones. On PCs set up by 1.0.0, remove the old connection in Windows' settings and use the new file
- **iPhone, iPad, Mac: set up once.** The profile no longer depends on full or split tunnel, and those from 1.0.0 stay as good as new ones. With a split tunnel, these devices now use your name servers, too
- **Windows: error 809 is gone** on PCs that trust many certificate authorities
- **Windows: the name servers of the VPN are asked first**
- The guide for Linux desktops names a package that was missing, and no longer suggests the VPN client built into Android, which does not accept the certificate
- The image can be built with older versions of Docker and with any umask

## 1.0.0 - 2026-12-24

The first release.

- IKEv2 for iPhone, iPad, Mac, Windows, Android and Linux, with a profile or script for each of them and QR codes for phones
- Site-to-site tunnels for routers, with a key for each one
- L2TP/IPsec for routers without IKEv2, can be switched off
- Fixed addresses, split and full tunnel, extra networks, DNS, devices kept apart
- Panel in English and Simplified Chinese, for administrators and for colleagues who only manage devices
- `vpn` on the command line
- Images for amd64 and arm64

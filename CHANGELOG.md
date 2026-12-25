# Changelog

Versions follow [semantic versioning](https://semver.org): a new major version if you have to do something when updating.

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

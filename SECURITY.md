# Security

## Reporting a problem

Please report it privately: on the [Security page](https://github.com/curtisatiwatt/ipsec-ui/security/advisories/new) of this repository, "Report a vulnerability". Do not open a public issue for it.

Helpful: what an attacker needs (nothing at all, a VPN login, a panel login), what they gain, and how to reproduce it. You will get an answer within a week.

## Supported versions

The newest release gets security fixes. The image `latest` is rebuilt every week, which brings in the fixes of Alpine Linux for strongSwan, OpenSSL and everything else:

```bash
docker compose pull && docker compose up -d
```

## What to expect

- Everything in the panel that needs rights goes through the agent, a fixed list of commands on a unix socket. Whoever takes over the panel's process can manage devices and settings like an administrator, and read device passwords. They cannot run programs as root, touch the server outside the container or read the private key of the certificate authority.
- Whoever can read the `data` directory has everything: private keys, device passwords, the L2TP key.
- L2TP/IPsec uses one key for everyone and the outdated IKEv1. Someone who knows the key and controls the network between a router and the server can pose as the server. Use IKEv2 wherever possible and switch L2TP off if nothing needs it.

# Contributing

Bug reports, fixes, translations and experience with more routers are all welcome. For anything bigger than a fix, please open an issue first, so that nobody works in vain.

## Try things out

You need Docker and Python 3. The panel alone, with invented data and without a VPN:

```bash
pip install flask babel
python3 tools/demo.py            # http://localhost:5086, admin / demo-password
```

The whole thing, from your working copy:

```bash
docker build -t ghcr.io/curtisatiwatt/ipsec-ui:1 . && docker compose up -d
```

## Tests

```bash
docker build -t ipsec-ui:test .

tests/unit.sh ipsec-ui:test                       # under a minute
IMAGE=ipsec-ui:test python3 tests/e2e/run.py      # the real container with real clients, about two minutes
docker run --rm -v "$PWD:/src:ro" -w /src ghcr.io/astral-sh/ruff check --no-cache
```

The end-to-end test publishes no ports, so it does not get in the way of a VPN server on the same machine. It needs the kernel modules `l2tp_ppp` and `xfrm_user`. `KEEP=1` leaves everything running afterwards, to look around in. GitHub runs all of this for every pull request.

Containers can imitate Windows and phones, but not all of their habits. If you change what ends up on a device, also run the workflow [Real clients](.github/workflows/clients.yml), with its button on the Actions page of your fork or by pushing to a branch named `real-clients`. It opens the file from the panel on Windows and in the Android app, connects, and checks what goes through the VPN.

## Add a language

1. `tools/translations.sh new fr` creates `ipsecui/web/translations/fr/LC_MESSAGES/messages.po`.
2. Translate it, with a program such as [Poedit](https://poedit.net) or any text editor. `%(name)s` and the like stay as they are, HTML tags too, and a literal percent sign is written `%%`.
3. Add the language to `LANGUAGES` in `ipsecui/web/i18n.py`.
4. `tools/translations.sh check`, then look at the pages with the demo panel. Phones have the least room.

Write the way you would explain it to a colleague: short sentences, no jargon where an ordinary word exists.

When you change an English text in the code, run `tools/translations.sh update` and translate what is new. If you do not speak a language, leave it empty and say so in the pull request.

## Where things are

| | |
|---|---|
| `ipsecui/agent/` | runs as root: strongSwan, xl2tpd, firewall, certificates, the configuration file |
| `ipsecui/rpc.py` | the socket between the agent and the panel |
| `ipsecui/web/` | the panel: Flask, templates, translations, the files for the devices |
| `ipsecui/web/clientfiles.py` | everything that ends up on a device |
| `ipsecui/cli.py` | the `vpn` command |
| `rootfs/` | the few configuration files of strongSwan and pppd |
| `tests/`, `tests/e2e/`, `tests/clients/` | unit tests, end-to-end test, tests with a real Windows and Android |
| `tools/` | demo panel, translations, screenshots |

Some rules that keep it simple:

- The panel never gets more rights. What needs root is a command of the agent, with all of its input checked there.
- `data/config.json` is the only configuration. Whatever can be derived from it is not stored.
- No new dependency where a few lines or a package from Alpine do the job, and no build step for JavaScript or CSS.

## A router is missing?

If you got one to work that is not in the panel yet, an issue with its model, firmware version and the values you entered is all it takes.

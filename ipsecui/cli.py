"""The command line inside the container: `docker exec -it ipsec-ui vpn --help`."""
import argparse
import getpass
import os
import sys
import time

from . import __version__, names
from .rpc import ApiError, Client

SOCKET = "/run/ipsec-ui/agent.sock"

MESSAGES = {
    "agent_down": "The VPN service is not running.",
    "bad_mode": "Choose full (everything) or split (only the VPN itself).",
    "strongswan_down": "Saved, but strongSwan is not answering right now. It takes effect as soon as it is back.",
    "exists": "There already is a device named {name}.",
    "not_found": "There is no device named {name}.",
    "bad_name": "Names are 1-63 letters, digits and . _ @ - and start with a letter or digit. "
                "They must not look like an IP address.",
    "bad_site_name": "The name of a site-to-site router cannot contain an @.",
    "bad_password": "Passwords are 8-128 letters, digits and . _ ~ + = @ % ! * , : -",
    "bad_network": "{value} is not an IPv4 subnet such as 192.168.50.0/24.",
    "lan_missing": "A site-to-site router needs the subnet behind it, e.g. --site 192.168.50.0/24",
    "overlap": "{value} overlaps with {other}.",
    "full": "All {size} device addresses are in use.",
    "not_running": "Not running: {names}",
}


def table(rows, header):
    rows = [header] + [[str(c) for c in row] for row in rows]
    widths = [max(len(row[i]) for row in rows) for i in range(len(header))]
    for row in rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())


def ago(seconds):
    for size, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if seconds >= size:
            return "%d %s" % (seconds // size, unit)
    return "%d s" % seconds


def show_device(d):
    info = d["info"]
    rows = [("Name", d["name"] + (" (disabled)" if d["disabled"] else "")), ("Server", info["host"] or "not set up yet")]
    if d["own_mode"]:
        rows.append(("Tunnel", d["own_mode"]))
    if d["kind"] == "client":
        rows += [("Password", d["password"]), ("VPN address", d["ikev2_address"] + " (IKEv2)")]
        if info["l2tp"]["works"]:
            rows += [("", d["l2tp_address"] + " (L2TP)"), ("L2TP shared key", d["psk"])]
    else:
        rows += [("Type", "site-to-site router"), ("Local ID", d["name"]), ("Remote ID", info["site_server_id"]),
                 ("Shared key", d["key"]), ("Local subnets", ", ".join(d["lan"])),
                 ("Remote subnets", ", ".join(d["reach"]))]
    for label, value in rows:
        print("%-16s %s" % (label, value))


def panel_password(args):
    from .web.accounts import DATA_DIR, MIN_PASSWORD, Accounts
    owner = os.stat(DATA_DIR)
    if os.geteuid() == 0:           # these files belong to the panel's user, so act as that user
        os.setgroups([])
        os.setgid(owner.st_gid)
        os.setuid(owner.st_uid)
    accounts = Accounts()
    if not names.valid_login(args.login) and not accounts.get(args.login):
        raise SystemExit("Login names are 2-32 letters, digits and . _ @ - and start with a letter or digit.")
    password = args.password or getpass.getpass("New password for %s (at least %d characters): " % (args.login, MIN_PASSWORD))
    if len(password) < MIN_PASSWORD:
        raise SystemExit("Too short: at least %d characters." % MIN_PASSWORD)
    if not args.password and password != getpass.getpass("Again: "):
        raise SystemExit("The two entries differ.")
    accounts.update(args.login, password=password, role="admin", create=True)
    print("Saved. %s is an administrator of the panel." % args.login)


def change_mode(args, call):
    texts = {"full": "everything (full tunnel)", "split": "only the VPN itself (split tunnel)"}
    kicked = 0
    if args.device:
        kicked = call("device.update", name=args.device, mode="" if args.mode == "default" else args.mode)["kicked"]
        print("%s sends through the VPN: %s" % (args.device, texts[call("device.get", name=args.device)["info"]["mode"]]))
    elif args.mode == "default":
        raise SystemExit("Which device? vpn mode default DEVICE")
    else:
        if args.mode:
            kicked = call("settings.update", mode=args.mode)["kicked"]
        print("Devices send through the VPN: " + texts[call("info")["mode"]])
        own = [(d["name"], texts[d["own_mode"]]) for d in call("device.list") if d["own_mode"]]
        for name, text in own:
            print("  except %-20s %s" % (name, text))
    if args.mode:
        print("Connected devices follow when they reconnect.")
    if kicked:
        print("%d connection(s) closed, because the internet access of these devices would have stopped." % kicked)


def build_parser():
    parser = argparse.ArgumentParser(prog="vpn", description="ipsec-ui %s on the command line" % __version__)
    sub = parser.add_subparsers(dest="cmd", metavar="COMMAND")
    sub.add_parser("status", help="services and who is connected")
    sub.add_parser("list", help="all devices")
    p = sub.add_parser("add", help="add a device")
    p.add_argument("name")
    p.add_argument("--password", default="", help="default: a random one")
    p.add_argument("--site", metavar="SUBNET", default="", help="a site-to-site router with this LAN behind it")
    p.add_argument("--note", default="")
    for name, text in (("show", "one device with its password or key"), ("passwd", "give a device a new random password"),
                       ("disable", "lock a device out, keep its settings"), ("enable", "let it in again"),
                       ("delete", "remove a device for good")):
        sub.add_parser(name, help=text).add_argument("name")
    p = sub.add_parser("mode", help="what goes through the VPN: everything (full) or only the VPN itself (split)")
    p.add_argument("mode", nargs="?", choices=("full", "split", "default"), help="default: a device does what the others do")
    p.add_argument("device", nargs="?", help="change it for this device only")
    p = sub.add_parser("panel-password", help="set the password of a panel login (creates the login if needed)")
    p.add_argument("login", nargs="?", default="admin")
    p.add_argument("--password", help=argparse.SUPPRESS)
    p = sub.add_parser("logs", help="recent log lines")
    p.add_argument("-n", type=int, default=100)
    sub.add_parser("health", help="exit code 0 if everything runs (Docker's health check)")
    return parser


def saved_anyway(call):
    """Changes are saved even if strongSwan is down for the moment: say so and carry on."""
    def _call(cmd, **values):
        try:
            return call(cmd, **values)
        except ApiError as exc:
            if exc.code != "strongswan_down":
                raise
            print(MESSAGES[exc.code], file=sys.stderr)
            return {"kicked": 0}
    return _call


def run(args, call):
    if args.cmd == "status":
        state = call("state")
        info = state["info"]
        print("Server: %s   strongSwan %s   %s tunnel" % (info["host"] or "not set up yet", state["strongswan"], info["mode"]))
        for s in state["services"]:
            print("  %-12s %s%s" % (s["name"], s["state"], " - " + s["detail"] if s["detail"] else ""))
        print()
        table([[s["device"] or "-", s["kind"], s["address"], s["remote"], ago(s["seconds"])] for s in state["sessions"]],
              ["CONNECTED", "TYPE", "VPN ADDRESS", "FROM", "SINCE"])
    elif args.cmd == "list":
        now = time.time()
        table([[d["name"], "site" if d["kind"] == "site" else "device", "disabled" if d["disabled"] else "active",
                ", ".join(d["lan"]) or d["ikev2_address"],
                ago(now - d["last_seen"]["time"]) + " ago" if d["last_seen"] else "never", d["note"]] for d in call("device.list")],
              ["NAME", "TYPE", "STATE", "VPN ADDRESS / LAN", "LAST SEEN", "NOTE"])
    elif args.cmd == "add":
        call("device.add", name=args.name, kind="site" if args.site else "client",
             password=args.password, lan=args.site, note=args.note, by="command line")
        show_device(call("device.get", name=args.name))
    elif args.cmd == "show":
        show_device(call("device.get", name=args.name))
    elif args.cmd == "mode":
        change_mode(args, call)
    elif args.cmd == "passwd":
        call("device.password", name=args.name)
        show_device(call("device.get", name=args.name))
    elif args.cmd in ("disable", "enable", "delete"):
        kicked = call("device." + args.cmd, name=args.name)["kicked"]
        print("%s: %sd%s" % (args.name, args.cmd, ", %d connection(s) closed" % kicked if kicked else ""))
    elif args.cmd == "logs":
        for when, source, text in call("logs", lines=args.n):
            print("%s %-10s %s" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(when)), source, text))
    elif args.cmd == "health":
        print(call("health"))


def main():
    parser = build_parser()
    args = parser.parse_args()
    if not args.cmd:
        parser.print_help()
        return 0
    if args.cmd == "panel-password":
        return panel_password(args)
    try:
        run(args, saved_anyway(Client(os.environ.get("IPSECUI_SOCKET", SOCKET)).call))
    except ApiError as exc:
        text = MESSAGES.get(exc.code, "Error: %s" % exc)
        print(text.format(**exc.params) if exc.code in MESSAGES else text, file=sys.stderr)
        return 1
    except BrokenPipeError:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())

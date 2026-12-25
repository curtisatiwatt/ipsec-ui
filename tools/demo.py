#!/usr/bin/env python3
"""The panel with invented data: for working on templates and for the screenshots in the README.

    python3 tools/demo.py [port]        then open http://localhost:5086, log in as admin / demo-password

Needs Flask, and Babel or gettext for other languages than English. No VPN, no root.
"""
import math
import os
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
work = pathlib.Path(tempfile.mkdtemp(prefix="ipsec-ui-demo-"))
os.environ["IPSECUI_PANEL_DATA"] = str(work / "panel")
os.environ["ADMIN_PASSWORD"] = "demo-password"
(work / "panel").mkdir()

from fakes import DirectAgent, make_engine  # noqa: E402

from ipsecui.web import admin  # noqa: E402
from ipsecui.web.app import create_app  # noqa: E402

HOUR, DAY = 3600, 86400
GB = 1 << 30
now = int(time.time())
random.seed(4500)


def build_engine():
    engine = make_engine(work, since=now - 12 * DAY - 7 * HOUR)
    if os.environ.get("DEMO_EMPTY"):
        return engine
    engine.settings_update(host="vpn.example.com", mode=os.environ.get("DEMO_MODE", "full"))
    engine.address = "203.0.113.10"
    devices = [
        ("alice-iphone", "Alice", 41), ("alice-macbook", "Alice", 41), ("bob-thinkpad", "Bob, remote", 38),
        ("carol-pixel", "Carol", 30), ("front-desk", "Windows PC at the front desk", 25), ("nas", "Backup server in the basement", 41),
        ("truck-07-router", "LTE router in the van", 12), ("old-tablet", "Lost on a trip", 40),
    ]
    for name, note, age in devices:
        engine.device_add(name, note=note, by="admin")
        engine.store.data["devices"][name]["created"] = now - age * DAY
    for name, lan, note in (("warehouse", "192.168.50.0/24", "Cameras and label printers"), ("workshop", "192.168.60.0/24", "PLCs, IR315")):
        engine.device_add(name, kind="site", lan=lan, note=note, by="admin")
        engine.store.data["devices"][name]["created"] = now - 20 * DAY
    engine.device_disable("old-tablet")
    engine.device_update("bob-thinkpad", mode="split")

    def online(ident, kind, device, address, remote, seconds, rx, tx, cipher="AES_GCM_16-256"):
        return {"id": str(ident), "kind": kind, "device": device, "address": address, "remote": remote, "seconds": seconds,
                "cipher": cipher, "rx": rx, "tx": tx}

    engine.swan.connected = [
        online(12, "site", "warehouse", "192.168.50.0/24", "198.51.100.23", 9 * DAY + 5 * HOUR, 48_300_000_000, 2_100_000_000),
        online(31, "ikev2", "nas", "10.86.1.15", "203.0.113.77", 6 * DAY + 2 * HOUR, 912_000_000, 27_400_000_000),
        online(58, "ikev2", "alice-macbook", "10.86.1.11", "198.51.100.140", 5 * HOUR + 1500, 184_000_000, 1_630_000_000),
        online(61, "ikev2", "bob-thinkpad", "10.86.1.12", "192.0.2.61", 2 * HOUR + 780, 52_000_000, 377_000_000),
        online(64, "ikev2", "alice-iphone", "10.86.1.10", "192.0.2.200", 1260, 3_100_000, 21_800_000),
    ]
    l2tp = online("ppp0", "l2tp", "truck-07-router", "10.86.2.16", "192.0.2.118", 3 * DAY + 3 * HOUR, 640_000_000, 210_000_000)
    engine.l2tp.sessions = lambda: [dict(l2tp, pid=0)]
    engine.last_seen = {
        "carol-pixel": {"time": now - 3 * HOUR, "remote": "192.0.2.77"}, "front-desk": {"time": now - 15 * HOUR, "remote": "198.51.100.9"},
        "old-tablet": {"time": now - 39 * DAY, "remote": "192.0.2.14"}, "workshop": {"time": now - 26 * HOUR, "remote": "198.51.100.88"}}
    # a working day: quiet at night, busiest in the afternoon
    engine.traffic.clear()
    for i in range(288):
        when = now - DAY + i * 300
        hour = time.localtime(when).tm_hour + time.localtime(when).tm_min / 60
        busy = 0.12 + max(0.0, math.sin((hour - 6.5) / 13 * math.pi)) ** 1.6
        engine.traffic.append([when, int(busy * random.uniform(24, 40) * 1e6), int(busy * random.uniform(38, 66) * 1e6)])
    for line in DEMO_LOG:
        engine.log._lines.append((now - 1300 + line[0], line[1], line[2]))
    return engine


DEMO_LOG = [
    (0, "strongswan", "08[IKE] <ikev2|64> 192.0.2.200 is initiating an IKE_SA"),
    (0, "strongswan", "11[IKE] <ikev2|64> sending end entity cert \"CN=vpn.example.com\""),
    (1, "strongswan", "07[IKE] <ikev2|64> received EAP identity 'alice-iphone'"),
    (1, "strongswan", "07[IKE] <ikev2|64> EAP method EAP_MSCHAPV2 succeeded, MSK established"),
    (1, "strongswan", "12[IKE] <ikev2|64> assigning virtual IP 10.86.1.10 to peer 'alice-iphone'"),
    (1, "strongswan", "12[IKE] <ikev2|64> CHILD_SA ikev2{212} established with TS 10.86.0.0/16 192.168.50.0/24 192.168.60.0/24 === 10.86.1.10/32"),
    (400, "pppd", "Peer truck-07-router authenticated with CHAP"),
]

def compile_translations():
    """Git has the readable catalogs only, and the image the compiled ones only."""
    for po in ROOT.glob("ipsecui/web/translations/*/LC_MESSAGES/messages.po"):
        mo = po.with_suffix(".mo")
        if shutil.which("msgfmt"):
            subprocess.run(["msgfmt", "-o", str(mo), str(po)], check=True)
            continue
        try:
            from babel.messages import mofile, pofile
        except ImportError:
            print("English only: other languages need Babel (pip install babel) or gettext")
            return
        with po.open("rb") as source, mo.open("wb") as target:
            mofile.write_mo(target, pofile.read_po(source))


MACHINE = {"load": (0.11, 0.08, 0.05), "cpus": 2, "uptime": 47 * DAY + 5 * HOUR, "memory_total": 2 * GB, "memory_used": int(0.6 * GB),
           "disk_total": 40 * GB, "disk_used": int(9.4 * GB)}

if __name__ == "__main__":
    compile_translations()
    admin.machine = lambda: MACHINE
    app = create_app(DirectAgent(build_engine()))
    app.config["SESSION_COOKIE_SECURE"] = False         # there is no https here, and Safari insists
    app.accounts.update("admin", name="Alex", last_login=now - 400, last_ip="192.0.2.61")
    if not os.environ.get("DEMO_EMPTY"):
        app.accounts.update("helpdesk", name="Help desk", password="demo-password", role="user", create=True, created_by="admin",
                            created=now - 20 * DAY, last_login=now - 2 * DAY, last_ip="198.51.100.9")
    app.run(host=os.environ.get("DEMO_BIND", "127.0.0.1"), port=int(sys.argv[1]) if len(sys.argv) > 1 else 5086,
            debug=bool(os.environ.get("DEMO_DEBUG")), use_reloader=False)

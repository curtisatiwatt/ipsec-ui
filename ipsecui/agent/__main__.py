"""The container's main process: `python3 -m ipsecui.agent`.

Runs as root and owns everything that needs it. It starts strongSwan, xl2tpd and the panel, and
answers the panel's requests on a unix socket.
"""
import grp
import os
import pwd
import signal
import stat
import subprocess
import sys
import threading

from .. import __version__
from ..rpc import Server
from .dhcp import Dhcp
from .engine import Engine
from .frontend import PORT, Frontend
from .logs import Syslog
from .supervisor import Process

DATA_DIR = "/data"
RUN_DIR = "/run/ipsec-ui"
AGENT_SOCKET = RUN_DIR + "/agent.sock"
WEB_USER = "ipsecui"
CHARON = "/usr/lib/strongswan/charon"


def truthy(value):
    return (value or "").strip().lower() in ("1", "true", "yes", "on")


def supplied_certificate(environ):
    crt, key = environ.get("PANEL_CERT", ""), environ.get("PANEL_KEY", "")
    if not crt and not key:
        return None
    for path in (crt, key):
        if not os.path.isfile(path):
            raise SystemExit("PANEL_CERT and PANEL_KEY must both name files inside the container; "
                             "%r is not there" % path)
    return crt, key


def check_container(log):
    """The mistakes people make when they write their own compose file."""
    with open("/proc/self/status") as fh:
        caps = int(next(l for l in fh if l.startswith("CapEff")).split()[1], 16)
    if not caps >> 12 & 1:
        raise SystemExit("The container needs cap_add: [NET_ADMIN]. Please start it with the project's compose.yaml.")
    with open("/proc/sys/net/ipv4/ip_forward") as fh:
        if fh.read().strip() != "1":
            log.write("agent", "warning: net.ipv4.ip_forward is 0, devices will reach nothing but this "
                               "server. Add the sysctls from the project's compose.yaml.")


def prepare_directories(user, group):
    """Owners and permissions as they should be, also after a backup was copied back by hand."""
    panel_data = DATA_DIR + "/panel"
    for path, mode, uid, gid in ((RUN_DIR, 0o711, 0, 0), (DATA_DIR, 0o711, 0, 0), (DATA_DIR + "/pki", 0o700, 0, 0),
                                 (panel_data, 0o700, user.pw_uid, group.gr_gid)):
        os.makedirs(path, exist_ok=True)
        os.chown(path, uid, gid)
        os.chmod(path, mode)
    for directory, uid, gid in ((DATA_DIR, 0, 0), (DATA_DIR + "/pki", 0, 0), (panel_data, user.pw_uid, group.gr_gid)):
        for entry in os.scandir(directory):
            # plain files only: the panel's user can put links into its own directory
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                os.chown(entry.path, uid, gid, follow_symlinks=False)
                if uid == 0:
                    os.chmod(entry.path, 0o600)
    return panel_data


def add_gateway_address(address, log):
    """The server's own address inside the VPN: something to ping, and the panel's address for
    those who do not publish its port."""
    res = subprocess.run(["ip", "addr", "add", address + "/32", "dev", "lo"], capture_output=True, text=True)
    if res.returncode != 0 and "exists" not in res.stderr:
        log.write("agent", "could not add %s: %s" % (address, res.stderr.strip()))


def main():
    os.umask(0o077)
    user, group = pwd.getpwnam(WEB_USER), grp.getgrnam(WEB_USER)
    panel_data = prepare_directories(user, group)

    engine = Engine(DATA_DIR, RUN_DIR)
    log = engine.log
    log.write("agent", "ipsec-ui %s" % __version__)
    check_container(log)
    Syslog(log).start()
    add_gateway_address(engine.plan.gateway, log)
    try:
        Dhcp(engine.plan.gateway, engine.routes_for, log).start()
    except OSError as exc:
        log.write("agent", "warning: Windows will not learn what goes through the VPN, port 67 cannot be used: %s" % exc)

    # only the panel's very first start needs it, and nothing else should see it
    password = {"ADMIN_PASSWORD": os.environ.pop("ADMIN_PASSWORD", "")}
    behind_proxy = truthy(os.environ.get("BEHIND_PROXY"))
    if behind_proxy and ":" not in os.environ.get("PANEL_PORT", ""):
        log.write("agent", "warning: the panel speaks plain http now, on a port that is open to everyone. "
                           "Put PANEL_PORT=127.0.0.1:%d into .env" % PORT)
    frontend = Frontend(RUN_DIR, engine.pki, log, user.pw_uid, group.gr_gid, gateway=engine.plan.gateway,
                        behind_proxy=behind_proxy, certificate=supplied_certificate(os.environ),
                        env={} if os.path.exists(panel_data + "/accounts.json") else password)
    engine.on_certificate = frontend.refresh_certificate

    def strongswan_started():
        engine.swan.wait_until_up()
        engine.sync()

    engine.processes = {
        "strongswan": Process("strongswan", [CHARON], log, on_start=strongswan_started),
        "xl2tpd": Process("xl2tpd", engine.l2tp.argv, log),
        "panel": frontend.app,
        "nginx": frontend.nginx,
    }
    engine.prepare()
    frontend.write()

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    server = Server(AGENT_SOCKET, engine.commands(), uids={0, user.pw_uid}, gid=group.gr_gid)
    threading.Thread(target=server.serve_forever, daemon=True, name="api").start()
    engine.processes["strongswan"].start()
    engine.switch_l2tp()
    engine.processes["panel"].start()
    engine.processes["nginx"].start()
    threading.Thread(target=engine.upkeep, args=(stop,), daemon=True, name="upkeep").start()
    if frontend.certificate:
        threading.Thread(target=watch_certificate, args=(frontend, stop), daemon=True).start()
    log.write("agent", "panel: %s port %d" % ("http, behind a reverse proxy," if frontend.behind_proxy else "https,", PORT))

    stop.wait()
    log.write("agent", "stopping")
    server.shutdown()
    for name in ("nginx", "panel", "xl2tpd", "strongswan"):
        engine.processes[name].stop()
    engine.save_stats()


def watch_certificate(frontend, stop):
    """A supplied certificate gets renewed by whoever supplied it."""
    while not stop.wait(3600):
        frontend.refresh_certificate()


if __name__ == "__main__":
    sys.exit(main())

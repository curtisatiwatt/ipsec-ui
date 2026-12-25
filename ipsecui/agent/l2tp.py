"""The L2TP half of L2TP/IPsec: configuration for xl2tpd and pppd, and the list of sessions."""
import fcntl
import os
import re
import signal
import socket
import struct
import time

from .store import write_private

PPP_DEVICE = "/dev/ppp"
_AF_PPPOX, _PX_PROTO_OL2TP = 24, 1          # linux/if_pppox.h
_TIOCSETD, _N_PPP = 0x5423, 3               # asm-generic/ioctls.h, linux/tty.h

_XL2TPD = """\
[global]
port = 1701
ipsec saref = no

[lns default]
assign ip = no
local ip = %(gateway)s
require authentication = yes
require chap = yes
refuse pap = yes
name = l2tpd
pppoptfile = %(options)s
length bit = yes
pass peer = yes
"""

_PPP = """\
require-mschap-v2
noccp
auth
mtu 1280
mru 1280
lcp-echo-interval 30
lcp-echo-failure 4
connect-delay 5000
"""


def ppp_problem():
    """Why L2TP cannot work here, or "" when it can. That is up to the host's kernel: asking for
    what xl2tpd and pppd need makes it load the modules, if it has them."""
    try:
        if not os.path.exists(PPP_DEVICE):
            os.mknod(PPP_DEVICE, 0o600 | 0o020000, os.makedev(108, 0))      # 0o020000 = character device
        os.close(os.open(PPP_DEVICE, os.O_RDWR))
    except OSError as exc:
        return "%s: %s" % (PPP_DEVICE, exc.strerror)
    if _kernel_l2tp() or _ppp_on_terminals():
        return ""
    return "the kernel module l2tp_ppp is missing"


def _kernel_l2tp():
    try:
        socket.socket(_AF_PPPOX, socket.SOCK_DGRAM, _PX_PROTO_OL2TP).close()
        return True
    except OSError:
        return False


def _ppp_on_terminals():
    """What xl2tpd falls back to: slower, but fine."""
    master, slave = os.openpty()
    try:
        fcntl.ioctl(slave, _TIOCSETD, struct.pack("i", _N_PPP))
        return True
    except OSError:
        return False
    finally:
        os.close(slave)
        os.close(master)


class L2tp:
    def __init__(self, run_dir, private_dir, plan):
        self.sessions_dir = os.path.join(run_dir, "ppp")        # written by /etc/ppp/ip-up
        self.conf = os.path.join(private_dir, "xl2tpd.conf")
        self.options = os.path.join(private_dir, "ppp-options")
        self.secrets = os.path.join(private_dir, "chap-secrets")  # /etc/ppp/chap-secrets links here
        self.control = os.path.join(private_dir, "l2tp-control")
        self.pidfile = os.path.join(private_dir, "xl2tpd.pid")
        self.plan = plan
        os.makedirs(self.sessions_dir, mode=0o700, exist_ok=True)

    @property
    def argv(self):
        return ["xl2tpd", "-D", "-c", self.conf, "-C", self.control, "-p", self.pidfile]

    def write(self, devices):
        """devices: {name: (host number, password, DNS servers)}. pppd reads all of this at every login,
        so nothing needs a restart."""
        write_private(self.conf, _XL2TPD % {"gateway": self.plan.l2tp_gateway, "options": self.options})
        write_private(self.options, _PPP)
        # after "--": options for this login. PPP has room for two DNS servers.
        write_private(self.secrets, "".join(
            '"%s" * "%s" %s --%s\n' % (name, password, self.plan.l2tp_address(number),
                                       "".join(" ms-dns " + server for server in dns[:2]))
            for name, (number, password, dns) in devices.items()))

    def sessions(self):
        result = []
        for interface in sorted(os.listdir(self.sessions_dir)):
            path = os.path.join(self.sessions_dir, interface)
            if not re.fullmatch(r"ppp\d+", interface):
                continue
            try:
                with open(path) as fh:
                    record = dict(line.split("=", 1) for line in fh.read().splitlines() if "=" in line)
                pid, since = int(record["pid"]), int(record["since"])
                with open("/proc/%d/comm" % pid) as fh:
                    if fh.read().strip() != "pppd":
                        raise ValueError(pid)
            except (OSError, ValueError, KeyError):
                _forget(path)                       # pppd died without running ip-down
                continue
            result.append({
                "id": interface, "kind": "l2tp", "device": record.get("name", ""),
                "address": record.get("address", ""), "remote": record.get("remote", ""),
                "seconds": max(0, int(time.time()) - since), "cipher": "", "pid": pid,
                "rx": _counter(interface, "rx_bytes"), "tx": _counter(interface, "tx_bytes"),
            })
        return result

    @staticmethod
    def hang_up(session):
        try:
            os.kill(session["pid"], signal.SIGTERM)
        except ProcessLookupError:
            pass


def _forget(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def _counter(interface, name):
    try:
        with open("/sys/class/net/%s/statistics/%s" % (interface, name)) as fh:
            return int(fh.read())
    except (OSError, ValueError):
        return 0

"""The real engine without strongSwan, xl2tpd, iptables or root: for unit tests and the demo."""
import subprocess
import time

from ipsecui.agent import engine as engine_module
from ipsecui.agent import pki
from ipsecui.agent.engine import Engine
from ipsecui.agent.logs import Log

pki.KEY = ["genpkey", "-quiet", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]      # RSA keys take seconds


class FakeSwan:
    """Remembers what it was asked to load; `connected` is what it reports as online."""

    def __init__(self):
        self.loaded = {}
        self.connected = []
        self.terminated = []

    def wait_until_up(self, timeout=20):
        return {}

    def sync(self, **configuration):
        self.loaded = configuration

    def sessions(self):
        return [dict(s) for s in self.connected]

    def terminate(self, ike_id):
        self.terminated.append(ike_id)
        self.connected = [s for s in self.connected if s["id"] != ike_id]

    def version(self):
        return "6.1.0"


class FakeProcess:
    def __init__(self, since=0):
        self.since = since
        self.running = self.wanted = True
        self.restarts = 0

    def start(self):
        self.running = self.wanted = True

    def stop(self):
        self.running = self.wanted = False

    def restart(self):
        self.restarts += 1


class QuietLog(Log):
    def write(self, source, text):
        with self._lock:
            self._lines.append((time.time(), source, text))


def make_engine(directory, environ=None, since=0):
    engine_module.ppp_problem = lambda: ""
    (directory / "data").mkdir(exist_ok=True)
    engine = Engine(str(directory / "data"), str(directory / "run"), environ=environ or {}, log=QuietLog())
    engine.swan = FakeSwan()
    engine.firewall._run = lambda *a, **k: subprocess.CompletedProcess(a, 0, "", "")
    engine.l2tp.sessions = lambda: []
    engine.processes = {name: FakeProcess(since) for name in ("strongswan", "xl2tpd", "panel", "nginx")}
    engine.prepare()
    engine.sync()
    return engine


class DirectAgent:
    """rpc.Client without the socket."""

    def __init__(self, engine):
        self.commands = engine.commands()

    def call(self, cmd, **args):
        return self.commands[cmd](**args)

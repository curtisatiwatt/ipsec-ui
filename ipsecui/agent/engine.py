"""What the panel and the CLI can ask for. Each public command validates its input, changes the
configuration and brings strongSwan, xl2tpd and the firewall in line with it.

Errors are `ApiError` codes; the panel turns them into sentences in the user's language.
"""
import collections
import ipaddress
import json
import os
import socket
import threading
import time

from .. import __version__, names
from ..rpc import ApiError
from .firewall import Firewall
from .l2tp import L2tp, ppp_problem
from .leases import Leases
from .logs import Log
from .pki import Pki
from .plan import DEFAULT_PREFIX, FIRST, LAST, Plan
from .store import Store, token, write_private
from .swan import Swan, site_server_id
from .vici import ViciError

NOTE_LENGTH = 120
MODES = ("full", "split")                       # what devices send through the VPN: all, or only what is for it
FULL_TUNNEL_DNS = ["1.1.1.1", "9.9.9.9"]        # when all traffic goes through and nothing is set
SAMPLE_SECONDS, SAMPLES = 300, 288              # traffic history: 24 hours in 5-minute steps


class Engine:
    def __init__(self, data_dir, run_dir, environ=os.environ, log=None):
        self.log = log or Log()
        self.run_dir = run_dir
        self.private_dir = os.path.join(run_dir, "private")
        os.makedirs(self.private_dir, mode=0o700, exist_ok=True)
        self.lock = threading.RLock()           # one change at a time
        self.stats_lock = threading.Lock()      # last_seen and traffic

        try:
            self.plan = Plan(environ.get("VPN_PREFIX") or DEFAULT_PREFIX)
        except ValueError as exc:
            raise SystemExit(str(exc)) from None
        first_mode = (environ.get("VPN_MODE") or "full").strip().lower()
        if first_mode not in MODES:
            raise SystemExit("VPN_MODE is either full or split, not %s" % first_mode)
        self.store = Store(os.path.join(data_dir, "config.json"), first_mode)
        self.stats_file = os.path.join(data_dir, "stats.json")
        self.env_host = (environ.get("VPN_HOST") or "").strip()
        if self.env_host and not names.valid_host(self.env_host):
            raise SystemExit("VPN_HOST=%s is neither a domain name nor an IPv4 address" % self.env_host)

        self.pki = Pki(os.path.join(data_dir, "pki"))
        self.swan = Swan()
        self.leases = Leases(os.path.join(run_dir, "leases"), self.plan)
        self.l2tp = L2tp(run_dir, self.private_dir, self.plan)
        self.firewall = Firewall(self.log)
        self.ppp_problem = ""

        self.processes = {}                     # name -> Process, filled in by main()
        self.on_certificate = lambda: None      # called when the panel's certificate changed
        self.panel_answers = lambda: True       # whether somebody could open the panel now
        self.address, self._resolved = "", ""   # what the host name resolves to, and which name that was
        self.last_seen = self._load_stats()
        self.traffic = collections.deque(maxlen=SAMPLES)
        self._counters = {}

    # ================================================================== start-up and upkeep
    def prepare(self):
        """Everything that has to exist before the daemons start."""
        if self.env_host and self.env_host != self.store.data["host"]:
            with self.store.edit() as cfg:
                cfg["host"] = self.env_host
        cfg = self.store.data
        for net in cfg["networks"] + self._lans(cfg):
            if ipaddress.ip_network(net).overlaps(self.plan.net) and not self._on_this_machine(net):
                self.log.write("agent", "warning: %s cannot be reached any more, because the VPN's own addresses "
                                        "are in %s now" % (net, self.plan.net))
        if self.pki.ensure_ca():
            self.log.write("agent", "created %s" % self.pki.ca_name())
        self.leases.create()
        self.ppp_problem = ppp_problem()
        if self.ppp_problem and self.store.data["l2tp"]["enabled"]:
            self.log.write("agent", "L2TP is not available on this machine: " + self.ppp_problem)
        self._certificates()
        self._write_l2tp()
        self._apply_firewall()

    def _certificates(self):
        """Issue or renew what is missing or about to expire -> True if anything changed."""
        with self.lock:
            host = self.store.data["host"]
            changed = bool(host) and self.pki.ensure_leaf("server", [host])
            panel = ([host] if host else []) + [self.plan.gateway, "localhost", "127.0.0.1"]
            if self.pki.ensure_leaf("panel", panel):
                self.on_certificate()
                changed = True
            return changed

    def upkeep(self, stop):
        """Background loop: traffic samples, dynamic DNS, certificate renewal."""
        ticks = 0
        while not stop.wait(60):
            ticks += 1
            try:
                self._sample(record=ticks % (SAMPLE_SECONDS // 60) == 0)
                if ticks % 5 == 0:
                    self._follow_address()
                if ticks % 10 == 0:
                    self.save_stats()
                if ticks % 720 == 0 and self._certificates():
                    self.sync()
            except Exception as exc:                # tomorrow is another day
                self.log.write("agent", "upkeep: %s: %s" % (type(exc).__name__, exc))

    def _follow_address(self):
        """A host name with dynamic DNS may point somewhere else now, and L2TP needs to know."""
        host = self.store.data["host"]
        address = resolve(host) if host and not names.is_ip(host) else ""
        if address and address != self.address:
            self.log.write("agent", "%s now resolves to %s (was %s)" % (host, address, self.address or "unknown"))
            self.address, self._resolved = address, host
            self.sync()

    # ================================================================== applying the configuration
    def _by_kind(self, cfg):
        enabled = {n: d for n, d in cfg["devices"].items() if not d["disabled"]}
        clients = {n: d for n, d in enabled.items() if d["kind"] == "client"}
        sites = {n: d for n, d in enabled.items() if d["kind"] == "site"}
        return clients, sites

    @staticmethod
    def _lans(cfg, disabled=False, except_for=None):
        """The networks behind site-to-site routers."""
        return [lan for name, d in sorted(cfg["devices"].items())
                if d["kind"] == "site" and d["disabled"] == disabled and name != except_for for lan in d["lan"]]

    def _on_this_machine(self, net):
        """Docker's network belongs to the VPN's range, but devices only get there when a network in the
        settings says so."""
        return ipaddress.ip_network(net).subnet_of(self.plan.docker)

    def _reach(self, cfg, except_for=None):
        """All there is to reach through the VPN, seen from a device or from the router `except_for`."""
        return [str(self.plan.net), *(n for n in cfg["networks"] if not self._on_this_machine(n)),
                *self._lans(cfg, except_for=except_for)]

    @staticmethod
    def _mode(cfg, device):
        """A device's own choice, or the one for everybody."""
        return device.get("mode") or cfg["mode"]

    def _routes(self, cfg, mode):
        """The subnets devices send through the VPN."""
        return ["0.0.0.0/0"] if mode == "full" else self._reach(cfg)

    def routes_for(self, address):
        """What the device with this address sends through the VPN; [] if there is no such device."""
        cfg = self.store.snapshot()
        clients, _ = self._by_kind(cfg)
        return next((self._routes(cfg, self._mode(cfg, d)) for d in clients.values()
                     if self.plan.ikev2_address(d["number"]) == address), [])

    @staticmethod
    def _dns(cfg, mode):
        return cfg["dns"] or (FULL_TUNNEL_DNS if mode == "full" else [])

    def _l2tp_on(self, cfg):
        return cfg["l2tp"]["enabled"] and not self.ppp_problem

    def sync(self):
        """Load the whole configuration into strongSwan. Safe to repeat at any time."""
        with self.lock:
            cfg = self.store.snapshot()
            clients, sites = self._by_kind(cfg)
            host = cfg["host"]
            self.leases.sync({n: (d["number"], self._mode(cfg, d)) for n, d in clients.items()},
                             {mode: self._dns(cfg, mode) for mode in MODES})
            if host != self._resolved:
                self.address, self._resolved = resolve(host) if host else "", host
            self.swan.sync(
                host=host,
                certificate=self.pki.read("server.crt") if host else "",
                key=self.pki.read("server.key") if host else "",
                ca=self.pki.read("ca.crt"),
                mode=cfg["mode"],
                routes={mode: self._routes(cfg, mode) for mode in MODES},
                devices={n: {"password": d["password"], "mode": self._mode(cfg, d)} for n, d in clients.items()},
                sites={n: {"key": d["key"], "lan": d["lan"],
                           "server_id": site_server_id(host, names.is_ip(host)),
                           "reach": self._reach(cfg, except_for=n)}
                       for n, d in sites.items()},
                # clients that check the server's identity expect the address they dialled. Never the
                # host name: see site_server_id()
                l2tp={"id": self.address or self.plan.gateway, "psk": cfg["l2tp"]["psk"]}
                if self._l2tp_on(cfg) else None)

    def _write_l2tp(self):
        cfg = self.store.snapshot()
        clients, _ = self._by_kind(cfg)
        self.l2tp.write({n: (d["number"], d["password"], self._dns(cfg, self._mode(cfg, d))) for n, d in clients.items()})

    def _apply_firewall(self):
        cfg = self.store.snapshot()
        own = {address: self._mode(cfg, d) for d in cfg["devices"].values()
               if d["kind"] == "client" and self._mode(cfg, d) != cfg["mode"]
               for address in (self.plan.ikev2_address(d["number"]), self.plan.l2tp_address(d["number"]))}
        self.firewall.apply(self.plan, mode=cfg["mode"], own=own, networks=cfg["networks"],
                            sites=self._lans(cfg), locked=self._lans(cfg, disabled=True), isolate=cfg["isolate"])

    def _apply(self):
        """After a configuration change -> None, or the error to report once the rest is done:
        when strongSwan is down, the change is saved and gets loaded as soon as it is back."""
        self._write_l2tp()
        self._apply_firewall()
        try:
            self.sync()
            return None
        except (OSError, ViciError) as exc:
            return ApiError("strongswan_down", detail=str(exc))

    @staticmethod
    def _report(problem, **result):
        if problem:
            raise problem
        return result

    # ================================================================== sessions
    def _sessions(self):
        """Everything that is connected, newest last. An L2TP login and the IPsec SA underneath
        are one session."""
        try:
            ike = self.swan.sessions()
        except (OSError, ViciError):
            ike = []
        result = [s for s in ike if s["kind"] != "l2tp"]
        transport = [s for s in ike if s["kind"] == "l2tp"]
        used = set()
        for session in self.l2tp.sessions():
            matching = [s for s in transport if s["remote"] == session["remote"]]
            session["ike"] = [s["id"] for s in matching]
            if matching:
                session["cipher"] = matching[0]["cipher"]
                used.update(session["ike"])
            result.append(session)
        # IPsec is up, but nobody has logged in to L2TP (yet)
        result += [dict(s, kind="l2tp-pending", id=s["id"]) for s in transport if s["id"] not in used]
        # strongSwan ignores case: "Phone" may have logged in as "phone"
        spelling = {name.lower(): name for name in self.store.data["devices"]}
        for session in result:
            session["device"] = spelling.get(session["device"].lower(), session["device"])
        return sorted(result, key=lambda s: -s["seconds"])

    def _kick(self, session, everyone):
        """Close one connection."""
        if session["kind"] != "l2tp":
            self.swan.terminate(session["id"])
            return
        self.l2tp.hang_up(session)
        # the IPsec SA too, unless another L2TP client behind the same address still uses it
        if not any(s["kind"] == "l2tp" and s["id"] != session["id"] and s["remote"] == session["remote"]
                   for s in everyone):
            for ike_id in session["ike"]:
                self.swan.terminate(ike_id)

    def _kick_device(self, name):
        everyone = self._sessions()
        mine = [s for s in everyone if s["device"] == name]
        for session in mine:
            self._kick(session, everyone)
        return len(mine)

    def _kick_stranded(self):
        """Devices that send everything here although most of it is no longer forwarded. They would go on
        until they connect again, and no VPN is better than no internet. Not over L2TP: there the router
        decides what it sends, and a new connection would change nothing."""
        cfg = self.store.snapshot()
        stranded = [s for s in self._sessions() if s.get("everything") and s["device"] in cfg["devices"]
                    and self._mode(cfg, cfg["devices"][s["device"]]) != "full"]
        for session in stranded:
            self.swan.terminate(session["id"])
        return len(stranded)

    def session_kick(self, id, kind):
        everyone = self._sessions()
        for session in everyone:
            if session["id"] == str(id) and session["kind"] == kind:
                self._kick(session, everyone)
                return {"device": session["device"]}
        raise ApiError("session_gone")

    # ------------------------------------------------------------------ traffic and last seen
    def _sample(self, record=False):
        now, rx, tx = int(time.time()), 0, 0
        seen, last_seen = {}, {}
        for s in self._sessions():
            key = (s["kind"], s["id"])
            old_rx, old_tx = self._counters.get(key, (0, 0))
            # counters start over when an SA is rekeyed
            seen[key] = (s["rx"], s["tx"])
            rx += s["rx"] - old_rx if s["rx"] >= old_rx else s["rx"]
            tx += s["tx"] - old_tx if s["tx"] >= old_tx else s["tx"]
            if s["device"]:
                last_seen[s["device"]] = {"time": now, "remote": s["remote"]}
        self._counters = seen
        with self.stats_lock:
            self.last_seen.update(last_seen)
            if not self.traffic:
                self.traffic.append([now, 0, 0])
            self.traffic[-1][1] += rx
            self.traffic[-1][2] += tx
            if record:
                self.traffic.append([now, 0, 0])

    def _load_stats(self):
        try:
            with open(self.stats_file) as fh:
                return json.load(fh)["last_seen"]
        except (OSError, ValueError, KeyError):
            return {}

    def save_stats(self):
        known = self.store.snapshot()["devices"]
        with self.stats_lock:
            self.last_seen = {n: v for n, v in self.last_seen.items() if n in known}
            write_private(self.stats_file, json.dumps({"last_seen": self.last_seen}))

    # ================================================================== status
    def info(self, device=None):
        """Facts that go into every device's configuration. `device`: as this one needs them."""
        cfg = self.store.snapshot()
        host = cfg["host"]
        mode = self._mode(cfg, device or {})
        return {
            "version": __version__,
            "configured": bool(host),
            "host": host,
            "host_locked": bool(self.env_host),
            "address": self.address or (host if names.is_ip(host) else ""),
            "vpn_name": cfg["vpn_name"],
            "mode": mode,
            "general_mode": cfg["mode"],
            "routes": self._routes(cfg, mode),
            "networks": cfg["networks"],
            "dns": cfg["dns"],
            "push_dns": self._dns(cfg, mode),
            "isolate": cfg["isolate"],
            "l2tp": {"enabled": cfg["l2tp"]["enabled"], "works": self._l2tp_on(cfg), "problem": self.ppp_problem},
            "site_server_id": site_server_id(host, names.is_ip(host)),
            "ca_name": self.pki.ca_name(),
            "nets": {"vpn": str(self.plan.net), "ikev2": str(self.plan.ikev2), "l2tp": str(self.plan.l2tp),
                     "gateway": self.plan.gateway, "machine": str(self.plan.docker[1])},
        }

    def ca(self):
        return self.pki.read("ca.crt")

    def _services(self):
        cfg = self.store.data
        result = []
        for name in ("strongswan", "xl2tpd"):
            process = self.processes.get(name)
            up = bool(process and process.running)
            state, detail = ("running" if up else "stopped"), ""
            if name == "xl2tpd" and not up:
                if not cfg["l2tp"]["enabled"]:
                    state = "off"
                elif self.ppp_problem:
                    state, detail = "unavailable", self.ppp_problem
            result.append({"name": name, "state": state, "since": process.since if up else 0, "detail": detail})
        result.append({"name": "firewall", "state": "stopped" if self.firewall.error else "running",
                       "since": 0, "detail": self.firewall.error})
        return result

    def state(self):
        devices = self.device_list()
        now = int(time.time())
        with self.stats_lock:
            traffic = [list(t) for t in self.traffic]
        return {
            "info": self.info(),
            "now": now,
            "strongswan": self.swan.version(),
            "services": self._services(),
            "sessions": self._sessions(),
            "devices": devices,
            "capacity": {"used": sum(d["kind"] == "client" for d in devices), "size": LAST - FIRST + 1},
            "traffic": traffic + [[now, 0, 0]],
            "certificate_expires": self.pki.expires("server") if self.store.data["host"] else 0,
        }

    def health(self):
        """For Docker's health check: raises unless everything that should run does. "docker compose up
        --wait" waits for this, and people open the panel right afterwards, with the password from the log."""
        self.swan.wait_until_up(timeout=3)
        down = [n for n, p in self.processes.items() if p.wanted and not p.running]
        if not down and not self.panel_answers():
            down = ["panel (no answer)"]
        if down:
            raise ApiError("not_running", names=", ".join(down))
        return "ok"

    def logs(self, lines=300, source=""):
        return self.log.tail(max(1, min(int(lines), 5000)), source or None)

    # ================================================================== devices
    def _public(self, name, device):
        number = device.get("number")
        return {
            "name": name, "kind": device["kind"], "disabled": device["disabled"], "note": device["note"],
            "created": device["created"], "created_by": device["created_by"], "own_mode": device.get("mode", ""),
            "lan": device.get("lan", []),
            "ikev2_address": self.plan.ikev2_address(number) if number else "",
            "l2tp_address": self.plan.l2tp_address(number) if number else "",
            "last_seen": self.last_seen.get(name),
        }

    def device_list(self):
        cfg = self.store.snapshot()
        return [self._public(n, d) for n, d in sorted(cfg["devices"].items(), key=lambda i: i[0].lower())]

    @staticmethod
    def _find(cfg, name):
        device = cfg["devices"].get(name)
        if device is None:
            raise ApiError("not_found", name=str(name)[:64])
        return device

    def device_get(self, name):
        """One device with its secrets."""
        cfg = self.store.snapshot()
        device = self._find(cfg, name)
        result = self._public(name, device)
        if device["kind"] == "client":
            result["password"] = device["password"]
            result["psk"] = cfg["l2tp"]["psk"]
        else:
            result["key"] = device["key"]
            result["reach"] = self._reach(cfg, except_for=name)
        result["sessions"] = [s for s in self._sessions() if s["device"] == name]
        result["info"] = self.info(device)
        return result

    def _check_lan(self, cfg, text, name):
        """Subnets behind a site-to-site router: valid, and overlapping with nothing else."""
        nets = self._parse_networks(text)
        if not nets:
            raise ApiError("lan_missing")
        taken = [(self.plan.net, self.plan.prefix + ".x.x (VPN)")]
        taken += [(ipaddress.ip_network(n), n) for n in cfg["networks"]]
        taken += [(ipaddress.ip_network(lan), "%s (%s)" % (lan, other)) for other, d in cfg["devices"].items()
                  if other != name for lan in d.get("lan", [])]
        self._check_overlap(nets, taken)
        return [str(n) for n in nets]

    @staticmethod
    def _parse_networks(text):
        try:
            return names.parse_networks(text)
        except ValueError as exc:
            raise ApiError("bad_network", value=str(exc)[:64]) from None

    @staticmethod
    def _check_overlap(nets, taken):
        for i, net in enumerate(nets):
            for other, label in taken + [(n, str(n)) for n in nets[:i]]:
                if net.overlaps(other):
                    raise ApiError("overlap", value=str(net), other=label)

    def device_add(self, name, kind="client", password="", lan="", note="", mode="", by=""):
        if not names.valid_device(name):
            raise ApiError("bad_name")
        self._check_mode(mode, "")
        if password and not names.valid_password(password):
            raise ApiError("bad_password")
        with self.lock:
            with self.store.edit() as cfg:
                if name.lower() in (n.lower() for n in cfg["devices"]):      # IKE identities ignore case
                    raise ApiError("exists", name=name)
                device = {"kind": kind, "disabled": False, "note": note[:NOTE_LENGTH],
                          "created": int(time.time()), "created_by": by}
                if kind == "client":
                    device["number"] = self.plan.free_number(
                        d["number"] for d in cfg["devices"].values() if d["kind"] == "client")
                    if device["number"] is None:
                        raise ApiError("full", size=LAST - FIRST + 1)
                    device["password"] = password or token(20)
                    device["mode"] = mode
                elif kind == "site":
                    if "@" in name:             # routers would send such an ID as an e-mail address
                        raise ApiError("bad_site_name")
                    device["lan"] = self._check_lan(cfg, lan, name)
                    device["key"] = password or token(32)
                else:
                    raise ApiError("bad_kind")
                cfg["devices"][name] = device
            problem = self._apply()
        return self._report(problem, **self.device_get(name))

    def device_update(self, name, note=None, lan=None, mode=None):
        """-> {"moved": True} if the router's subnet changed, "switched" if the mode did"""
        with self.lock:
            with self.store.edit() as cfg:
                device = self._find(cfg, name)
                if note is not None:
                    device["note"] = note[:NOTE_LENGTH]
                moved = switched = False
                if mode is not None and device["kind"] == "client":
                    self._check_mode(mode, "")
                    before, device["mode"] = self._mode(cfg, device), mode
                    switched = before != self._mode(cfg, device)
                if lan is not None and device["kind"] == "site":
                    before, device["lan"] = device["lan"], self._check_lan(cfg, lan, name)
                    moved = before != device["lan"]
            problem = self._apply() if moved or switched else None
        kicked = self._kick_device(name) if moved else self._kick_stranded() if switched else 0
        return self._report(problem, kicked=kicked, moved=moved, switched=switched)

    def device_password(self, name, password=""):
        if password and not names.valid_password(password):
            raise ApiError("bad_password")
        with self.lock:
            with self.store.edit() as cfg:
                device = self._find(cfg, name)
                if device["kind"] == "client":
                    device["password"] = password or token(20)
                else:
                    device["key"] = password or token(32)
            problem = self._apply()
        return self._report(problem, kicked=self._kick_device(name))

    def device_disable(self, name):
        return self._set_disabled(name, True)

    def device_enable(self, name):
        return self._set_disabled(name, False)

    def _set_disabled(self, name, disabled):
        with self.lock:
            with self.store.edit() as cfg:
                device = self._find(cfg, name)
                device["disabled"] = disabled
            problem = self._apply()
        return self._report(problem, kicked=self._kick_device(name) if disabled else 0)

    def device_delete(self, name):
        with self.lock:
            with self.store.edit() as cfg:
                self._find(cfg, name)
                del cfg["devices"][name]
            problem = self._apply()
        return self._report(problem, kicked=self._kick_device(name))

    # ================================================================== settings
    def settings_update(self, **values):
        """host, vpn_name, mode, networks, dns, isolate, l2tp -> {"changed": what devices notice of it, a
        list of "address", "mode" and "routes", "kicked": how many of them had to be disconnected}"""
        with self.lock:
            with self.store.edit() as cfg:
                before = self._device_facing(cfg)
                for key, value in values.items():
                    setter = getattr(self, "_set_" + key, None)
                    if setter is None:
                        raise ApiError("unknown_setting", name=str(key)[:32])
                    setter(cfg, value)
                after = self._device_facing(cfg)
            self._certificates()
            problem = self._apply()
            self.switch_l2tp()
        first_setup = not before["address"][0]
        changed = [what for what in before if before[what] != after[what] and not first_setup]
        return self._report(problem, changed=changed, kicked=self._kick_stranded())

    def _device_facing(self, cfg):
        return {"address": (cfg["host"], cfg["vpn_name"]), "mode": cfg["mode"], "routes": self._routes(cfg, "split")}

    def _set_host(self, cfg, value):
        value = (value or "").strip().lower().rstrip(".")
        if self.env_host and value != self.env_host:
            raise ApiError("host_locked")
        if not names.valid_host(value):
            raise ApiError("bad_host")
        cfg["host"] = value

    def _set_vpn_name(self, cfg, value):
        if not names.valid_vpn_name(value):
            raise ApiError("bad_vpn_name")
        cfg["vpn_name"] = value

    @staticmethod
    def _check_mode(value, *also):
        if value not in MODES + also:
            raise ApiError("bad_mode")

    def _set_mode(self, cfg, value):
        self._check_mode(value)
        cfg["mode"] = value

    def _set_networks(self, cfg, value):
        nets = self._parse_networks(value)
        self._check_overlap([n for n in nets if not self._on_this_machine(n)],
                            [(self.plan.net, self.plan.prefix + ".x.x (VPN)")] + [
                                (ipaddress.ip_network(lan), "%s (%s)" % (lan, name))
                                for name, d in cfg["devices"].items() for lan in d.get("lan", [])])
        cfg["networks"] = [str(n) for n in nets]

    def _set_dns(self, cfg, value):
        try:
            servers = names.parse_addresses(value)
        except ValueError as exc:
            raise ApiError("bad_address", value=str(exc)[:64]) from None
        if len(servers) > 3:
            raise ApiError("too_many_dns")
        cfg["dns"] = servers

    def _set_isolate(self, cfg, value):
        cfg["isolate"] = bool(value)

    def _set_l2tp(self, cfg, value):
        cfg["l2tp"]["enabled"] = bool(value)

    def switch_l2tp(self):
        process = self.processes.get("xl2tpd")
        if process:
            if self._l2tp_on(self.store.data):
                process.start()
            else:
                process.stop()

    def l2tp_key(self, rotate=False):
        """The key all L2TP devices share."""
        if rotate:
            with self.lock:
                with self.store.edit() as cfg:
                    cfg["l2tp"]["psk"] = token(32)
                self._report(self._apply())
        return self.store.data["l2tp"]["psk"]

    def service_restart(self, name):
        if name not in ("strongswan", "xl2tpd"):
            raise ApiError("unknown_service")
        if name == "xl2tpd" and not self._l2tp_on(self.store.data):
            raise ApiError("l2tp_off")
        self.processes[name].restart()
        return "ok"

    def commands(self):
        """The complete list of what a client of the socket can do."""
        return {
            "state": self.state, "info": self.info, "ca": self.ca, "health": self.health, "logs": self.logs,
            "device.list": self.device_list, "device.get": self.device_get, "device.add": self.device_add,
            "device.update": self.device_update, "device.password": self.device_password,
            "device.disable": self.device_disable, "device.enable": self.device_enable,
            "device.delete": self.device_delete, "session.kick": self.session_kick,
            "settings.update": self.settings_update, "l2tp.key": self.l2tp_key,
            "service.restart": self.service_restart,
        }


def resolve(host):
    """The IPv4 address of a host name, "" when it has none (right now)."""
    if names.is_ip(host):
        return host
    try:
        return socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
    except OSError:
        return ""

#!/usr/bin/env python3
"""End-to-end test: the real container, the real panel, real VPN clients.

    python3 tests/e2e/run.py            builds the image first
    IMAGE=... python3 tests/e2e/run.py  tests an existing image

Needs Docker, nothing else. Clients are containers that use the files a user would download.
KEEP=1 leaves everything running afterwards, VPN_PREFIX=10.97 tests another address range, and
LEGACY=1 pretends the kernel has no nf_tables.
"""
import base64
import http.cookiejar
import json
import os
import pathlib
import plistlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PROJECT, CLIENT_IMAGE = "ipsecui-e2e", "ipsecui-e2e-client"
IMAGE = re.search(r"image: (\S+)", (ROOT / "compose.yaml").read_text())[1]
HOST, SERVER = "vpn.example.test", "203.0.113.2"
PREFIX = os.environ.get("VPN_PREFIX", "10.86")
# two devices behind one NAT router, and the network behind a site-to-site router
LANS = {"home": "192.168.77", "warehouse": "192.168.50"}
WORK = pathlib.Path(tempfile.mkdtemp(prefix="ipsecui-e2e-"))
DATA = WORK / "data"
COMPOSE = ["docker", "compose", "-p", PROJECT, "-f", str(ROOT / "compose.yaml"), "-f", str(HERE / "compose.yaml")]
if os.environ.get("LEGACY"):
    (WORK / "no-nft.sh").write_text("#!/bin/sh\necho no nf_tables here >&2\nexit 1\n")
    (WORK / "no-nft.sh").chmod(0o755)
    (WORK / "legacy.yaml").write_text("services: {ipsec-ui: {volumes: ['%s/no-nft.sh:/usr/sbin/xtables-nft-multi:ro']}}\n" % WORK)
    COMPOSE += ["-f", str(WORK / "legacy.yaml")]
SESSION_COOKIE = re.compile(r'name="csrf" value="([^"]+)"')


def run(*argv, check=True, stdin=None, env=None, timeout=300):
    res = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout,
                         env=dict(os.environ, E2E_DATA=str(DATA), **(env or {})))
    if check and res.returncode != 0:
        raise AssertionError("%s\n%s%s" % (" ".join(argv), res.stdout[-3000:], res.stderr[-3000:]))
    return res.stdout


def wait_for(what, condition, seconds=20):
    deadline = time.monotonic() + seconds
    while True:
        value = condition()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for " + what)
        time.sleep(0.3)


SNIFFER = """
import socket, sys, time
sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
sock.settimeout(0.2)
end, found = time.time() + float(sys.argv[1]), 0
while time.time() < end:
    try:
        data, (interface, protocol, direction, *_) = sock.recvfrom(100)
    except TimeoutError:
        continue
    found += (protocol == 0x0800 and direction == 4 and interface.startswith("eth")
              and (socket.inet_ntoa(data[16:20]).startswith(sys.argv[2]) or data[9] == 17 and data[20:22] == bytes([6, 165])))
print(found)
"""


class Server:
    """The container under test."""

    def __init__(self):
        self.id = ""

    def start(self, **settings):
        """`settings`: what would be in .env"""
        run(*COMPOSE, "up", "-d", "--pull", "never", "ipsec-ui", env=settings)
        self.id = run(*COMPOSE, "ps", "-q", "ipsec-ui").strip()
        self.healthy()

    def healthy(self):
        wait_for("the server", lambda: subprocess.run(["docker", "exec", self.id, "vpn", "health"], capture_output=True).returncode == 0, 60)

    def log(self):
        res = subprocess.run(["docker", "logs", self.id], capture_output=True, text=True)
        return res.stdout + res.stderr

    def vpn(self, *args):
        return run("docker", "exec", self.id, "vpn", *args)

    def restart(self):
        run("docker", "restart", self.id)
        self.healthy()
        wait_for("the panel", Panel.up)

    def sh(self, script):
        return run("docker", "exec", self.id, "sh", "-c", script)

    def setup_script(self, device):
        """The same as the panel's download"""
        code = ("import sys; from ipsecui.rpc import Client; from ipsecui.web import clientfiles\n"
                "agent = Client('/run/ipsec-ui/agent.sock'); device = agent.call('device.get', name=sys.argv[1])\n"
                "print(clientfiles.client_script(device, device['info'], agent.call('ca')).decode())")
        return run("docker", "exec", self.id, "python3", "-P", "-c", code, device)

    def in_clear(self, seconds, addresses):
        """Count packets for these addresses that leave the container without encryption, in the background."""
        return subprocess.Popen(["docker", "exec", self.id, "python3", "-c", SNIFFER, str(seconds), addresses],
                                stdout=subprocess.PIPE, text=True)


class Box:
    """A machine somewhere: a container with a shell."""

    def __init__(self, name, network, address=None, command=None):
        self.name = "%s-%s" % (PROJECT, name)
        run("docker", "rm", "-f", self.name, check=False)
        run("docker", "run", "-d", "--name", self.name, "--network", "%s_%s" % (PROJECT, network), *(["--ip", address] if address else []),
            "--cap-add", "NET_ADMIN", "--device-cgroup-rule", "c 108:0 rwm", "--sysctl", "net.ipv4.ip_forward=1",
            *(["--add-host", "%s:%s" % (HOST, SERVER)] if network == "home" else []), CLIENT_IMAGE, *(command or []))

    def sh(self, script, check=True, stdin=None):
        return run("docker", "exec", *(["-i"] if stdin is not None else []), self.name, "sh", "-c", script, check=check, stdin=stdin)

    def join(self, network, address):
        run("docker", "network", "connect", "--ip", address, "%s_%s" % (PROJECT, network), self.name)

    def strongswan(self):
        self.sh("pkill charon; pkill xl2tpd; sleep 0.3; rm -f /run/charon.pid /etc/swanctl/conf.d/*")
        run("docker", "exec", "-d", self.name, "sh", "-c", "/usr/lib/strongswan/charon >/tmp/charon.log 2>&1")
        wait_for("strongSwan on " + self.name, lambda: "uptime" in self.sh("swanctl --stats 2>&1", check=False))

    def address(self):
        found = re.findall(r"inet (%s\.[12]\.\d+)" % re.escape(PREFIX), self.sh("ip -4 addr"))
        return found[0] if found else ""

    def connect(self, script):
        """Run a setup script downloaded from the panel -> the VPN address it gets."""
        self.strongswan()
        self.sh("cat > /tmp/setup.sh && sh /tmp/setup.sh", stdin=script)
        return wait_for(self.name + " to connect", self.address, 15)

    def refused(self, script):
        """The same, expected to fail."""
        self.strongswan()
        self.sh("cat > /tmp/setup.sh && sh /tmp/setup.sh", stdin=script, check=False)
        time.sleep(3)
        return "ESTABLISHED" not in self.sh("swanctl --list-sas")

    def reaches(self, target, seconds=5):
        return subprocess.run(["docker", "exec", self.name, "sh", "-c", "for i in $(seq %d); do ping -c1 -W1 %s && exit 0; done; exit 1" % (seconds, target)],
                              capture_output=True).returncode == 0


class Panel:
    """A browser without a screen."""

    trusted = False         # the certificate names the server only once the setup is done

    def __init__(self, language=""):
        context = ssl.create_default_context(cadata=run("docker", "exec", server.id, "cat", "/data/pki/ca.crt"))
        if not Panel.trusted:
            context.check_hostname = False
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(self.jar))
        self.opener.addheaders = [("Host", HOST), ("Accept-Language", language or "en")]
        self.token = ""

    @staticmethod
    def base():
        return "https://%s:9500" % HOST

    @staticmethod
    def up():
        try:
            return Panel().get("/login")[0] == 200
        except (AssertionError, OSError):
            return False

    def _open(self, request):
        try:
            with self.opener.open(request, timeout=30) as resp:
                status, body, headers = resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as exc:
            status, body, headers = exc.code, exc.read(), exc.headers
        text = body.decode(errors="replace")
        found = SESSION_COOKIE.search(text)
        if found:
            self.token = found.group(1)
        return status, text, headers

    def get(self, path):
        return self._open(self.base() + path)

    def post(self, path, **form):
        data = urllib.parse.urlencode(dict(form, csrf=self.token)).encode()
        return self._open(urllib.request.Request(self.base() + path, data=data))

    def login(self, name, password):
        self.get("/login")
        status, text, _ = self.post("/login", username=name, password=password)
        return status == 200 and 'action="/logout"' in text

    def file(self, device, what):
        status, text, _ = self.get("/devices/%s/files/%s" % (device, what))
        assert status == 200, "download %s of %s: %d" % (what, device, status)
        return text


server = Server()
results = []


def check(name, passed):
    results.append((name, bool(passed)))
    print("  %s  %s" % ("ok    " if passed else "FAILED", name), flush=True)
    if not passed and os.environ.get("GITHUB_ACTIONS"):
        print("::error title=End-to-end test::" + name, flush=True)


def section(title):
    print("\n" + title, flush=True)


def resolve_test_host():
    """Let this process find vpn.example.test without touching /etc/hosts."""
    import socket
    original = socket.getaddrinfo
    socket.getaddrinfo = lambda host, *a, **k: original(SERVER if host == HOST else host, *a, **k)


def tests():
    section("First start")
    log = server.log()
    password = re.search(r"Password\s+(\S+)", log)
    check("the log shows the first password", password)
    check("the firewall is up", "firewall rules loaded (iptables-%s)" % ("legacy" if os.environ.get("LEGACY") else "nft") in log)
    panel = Panel()
    check("a wrong password is refused", not panel.login("admin", "wrong-password"))
    check("logging in works", panel.login("admin", password.group(1)))
    check("the first page is the setup", "/welcome" in panel.get("/")[1])
    check("the address from the browser is suggested", 'value="%s"' % HOST in panel.get("/welcome")[1])
    check("everything goes through the VPN unless one says otherwise", re.search(r'value="full"[^>]* checked', panel.get("/welcome")[1]))
    status, text, _ = panel.post("/welcome", host=HOST, mode="split")
    check("the setup ends at the device list", status == 200 and "The VPN is running" in text)
    Panel.trusted = True
    check("the panel now has a certificate for its own name", wait_for("nginx to take it", Panel.up))
    panel = Panel()
    panel.login("admin", password.group(1))
    chinese = Panel("zh-CN,zh;q=0.9")
    check("a Chinese browser gets Chinese", 'lang="zh-CN"' in chinese.get("/login")[1] and "登录" in chinese.get("/login")[1])
    chinese.get("/language/en?next=/login")
    check("and can switch to English", 'lang="en"' in chinese.get("/login")[1])
    plain = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{redirect_url}", "--resolve", "%s:9500:%s" % (HOST, SERVER),
                            "http://%s:9500/devices" % HOST], capture_output=True, text=True).stdout
    check("http:// is sent to https://", plain == "308 https://%s:9500/devices" % HOST)

    section("IKEv2 devices")
    for name in ("laptop", "phone"):
        panel.post("/devices", name=name, kind="client", note="test")
    laptop, phone = Box("laptop", "internet", "203.0.113.11"), Box("phone", "internet", "203.0.113.12")
    check("the downloaded script connects a Linux machine", laptop.connect(panel.file("laptop", "script")) == PREFIX + ".1.10")
    profile = plistlib.loads(panel.file("phone", "apple").encode())
    ike = next(p for p in profile["PayloadContent"] if p["PayloadType"] == "com.apple.vpn.managed")["IKEv2"]
    ca = next(p for p in profile["PayloadContent"] if p["PayloadType"] == "com.apple.security.root")["PayloadContent"]
    check("a client with the Apple profile's values connects", phone.connect(apple_like(ike, ca)) == PREFIX + ".1.11")
    # Windows names every certificate authority it knows in its first message. That can be hundreds.
    phone.sh("cd /etc/swanctl/x509ca && for i in $(seq 600); do openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
             " -keyout /dev/null -out root$i.crt -subj /CN=Root$i -days 9 2>/dev/null; done")
    check("even with 600 certificate authorities in its first message", phone.connect(apple_like(ike, ca)) == PREFIX + ".1.11"
          and phone.sh("cat /tmp/charon.log").count("sending cert request for") > 600)
    phone.sh("cd /etc/swanctl/x509ca && rm root*.crt")
    phone.connect(apple_like(ike, ca))
    check("the server answers at its VPN address", laptop.reaches(PREFIX + ".1.1"))
    check("devices reach each other", laptop.reaches(PREFIX + ".1.11") and phone.reaches(PREFIX + ".1.10"))
    page = laptop.sh("curl -s --cacert /etc/swanctl/x509ca/ipsec-ui-ca.crt https://%s.1.1:9500/login" % PREFIX, check=False)
    check("the panel opens through the VPN, with a valid certificate", "username" in page)
    check("the overview lists both", all(n in panel.get("/")[1] for n in ("laptop", "phone", PREFIX + ".1.10")))
    routes = laptop.sh("ip route show table 220")
    check("only VPN traffic goes through the VPN", "default" not in routes and "%s.0.0/16" % PREFIX in routes)

    # Windows introduces itself with its IP address, and asks for its routes once it is connected
    laptop.connect(windows_like(panel.file("laptop", "script")))
    check("Windows learns what goes through the VPN", asked_like_windows(laptop) == [PREFIX + ".0.0/16"])
    check("others keep broadcasts for their own network", "255.255.255.255" in laptop.sh("swanctl --list-sas")
          and "255.255.255.255" not in phone.sh("swanctl --list-sas"))
    laptop.connect(panel.file("laptop", "script"))

    section("One device, one login")
    second = Box("second", "internet", "203.0.113.13")
    check("the same login from elsewhere gets the same address", second.connect(panel.file("laptop", "script")) == PREFIX + ".1.10")
    check("and replaces the first connection", wait_for("one session", lambda: server.vpn("status").count("laptop ") == 1) and "203.0.113.13" in server.vpn("status"))
    shouted = panel.file("laptop", "script").replace('"laptop"', '"LapTop"')
    check("the user name may be typed in any case", second.connect(shouted) == PREFIX + ".1.10"
          and re.search(r"^laptop .*203\.0\.113\.13", server.vpn("status"), re.M))
    second.sh("pkill charon")
    check("the first one can come back", laptop.connect(panel.file("laptop", "script")) == PREFIX + ".1.10")

    section("Two devices behind one router")
    router = Box("home-router", "internet", "203.0.113.20")
    router.join("home", "192.168.77.1")
    router.sh("iptables -t nat -A POSTROUTING -s 192.168.77.0/24 -o eth0 -j MASQUERADE")
    behind = []
    for number, name in enumerate(("home-pc", "home-tablet")):
        panel.post("/devices", name=name, kind="client")
        box = Box(name, "home", "192.168.77.%d" % (10 + number))
        box.sh("ip route add default via 192.168.77.1")
        behind.append((box, box.connect(panel.file(name, "script"))))
    check("both connect", [a for _, a in behind] == [PREFIX + ".1.12", PREFIX + ".1.13"])
    check("and reach each other through the VPN", behind[0][0].reaches(behind[1][1]) and behind[1][0].reaches(PREFIX + ".1.10"))

    section("Site-to-site")
    camera = Box("camera", "warehouse", "192.168.50.30")
    site = Box("site-router", "internet", "203.0.113.30")
    site.join("warehouse", "192.168.50.1")
    camera.sh("ip route add default via 192.168.50.1")
    status, text, _ = panel.post("/devices", name="warehouse", kind="site", lan=PREFIX + ".5.0/24")
    check("a subnet inside the VPN's range is refused", "overlaps" in text)
    status, text, _ = panel.post("/devices", name="warehouse", kind="site", lan="192.168.50.0/24")
    check("the router's page shows its values", "192.168.50.0" in text and "Router settings" in text)
    script = panel.file("warehouse", "script")
    site.strongswan()
    site.sh("cat > /tmp/setup.sh && sh /tmp/setup.sh", stdin=script)
    wait_for("the site", lambda: "INSTALLED" in site.sh("swanctl --list-sas"))
    laptop.connect(panel.file("laptop", "script"))
    check("a device reaches a camera behind the router", laptop.reaches("192.168.50.30"))
    check("the camera reaches the device", camera.reaches(PREFIX + ".1.10"))
    l2tp_key = re.search(r"L2TP shared key\s+(\S+)", server.vpn("show", "laptop")).group(1)
    site_key = re.search(r"Shared key\s+(\S+)", server.vpn("show", "warehouse")).group(1)
    impostor = Box("impostor", "internet", "203.0.113.66")
    check("the L2TP key cannot be used to pose as the site", impostor.refused(script.replace(site_key, l2tp_key)))
    check("the real site is still connected", laptop.reaches("192.168.50.30"))
    site.strongswan()
    site.sh("sh /tmp/setup.sh", stdin="")
    site.sh("cat > /tmp/other.sh && sh /tmp/other.sh", stdin=script.replace('"warehouse"', '"WareHouse"'))
    wait_for("the site", lambda: "INSTALLED" in site.sh("swanctl --list-sas"))
    panel.post("/devices/warehouse/disable")
    check("disabling ends it, however the router spells its ID", "warehouse" not in server.vpn("status"))
    panel.post("/devices/warehouse/enable")
    site.strongswan()
    site.sh("sh /tmp/setup.sh")
    wait_for("the site", lambda: "INSTALLED" in site.sh("swanctl --list-sas"))

    section("L2TP/IPsec")
    panel.post("/devices", name="old-router", kind="client")
    secret = server.vpn("show", "old-router")
    old = Box("old-router", "internet", "203.0.113.40")

    def dial():
        old.strongswan()
        old.sh("l2tp-connect old-router %s %s %s" % (re.search(r"Password\s+(\S+)", secret).group(1), l2tp_key, SERVER))
        address = wait_for("L2TP", old.address)
        old.sh("ip route add %s.0.0/16 dev ppp0" % PREFIX)
        return address
    check("a router gets its fixed address", dial() == PREFIX + ".2.14")
    check("it reaches IKEv2 devices, and they reach it", old.reaches(PREFIX + ".1.10") and laptop.reaches(PREFIX + ".2.14"))
    check("the overview shows it with its public address", re.search(r"old-router\s+l2tp\s+%s\.2\.14\s+203\.0\.113\.40" % re.escape(PREFIX), server.vpn("status")))
    old.sh("pkill -9 xl2tpd; pkill -9 pppd; pkill -9 charon; ip xfrm state flush; ip xfrm policy flush; sleep 1")
    check("after losing its connection it dials in again", dial() == PREFIX + ".2.14" and laptop.reaches(PREFIX + ".2.14", 8))
    check("and is listed once", server.vpn("status").count("old-router ") == 1)
    names = "cat /run/ppp/resolv.conf"
    check("with a split tunnel it keeps its name servers", "1.1.1.1" not in old.sh(names, check=False))
    panel.post("/devices/old-router/mode", mode="full")
    check("with a full tunnel it gets ours, although the others do not", dial() and "nameserver 1.1.1.1\nnameserver 9.9.9.9" in old.sh(names))
    panel.post("/devices/old-router/mode", mode="")
    check("L2TP without IPsec gets no answer", "1701" not in impostor.sh("printf x | nc -u -w2 %s 1701; echo done" % SERVER))

    section("Networks behind the server, and full tunnel")
    printer = Box("printer", "office", "198.51.100.30")
    check("an office network is out of reach at first", not laptop.reaches("198.51.100.30", 2))
    machine = PREFIX + ".0.1"
    check("so is the machine under the container", not laptop.reaches(machine, 2))
    panel.post("/settings/traffic", mode="split", networks="198.51.100.0/24 %s/32" % machine, dns="")
    check("which can be added like any network, for those who are connected too", laptop.reaches(machine))
    laptop.connect(panel.file("laptop", "script"))
    check("the office is reachable once it is added", laptop.reaches("198.51.100.30"))
    panel.post("/settings/traffic", mode="split", networks="", dns="192.168.50.30")
    laptop.connect(panel.file("laptop", "script"))
    log = laptop.sh("cat /tmp/charon.log")
    check("split tunnel: a name server, for all names", "installing DNS server 192.168.50.30" in log and "INTERNAL_DNS_DOMAIN" in log)
    panel.post("/settings/traffic", mode="full", networks="", dns="")
    laptop.connect(panel.file("laptop", "script"))
    check("full tunnel: everything goes through the VPN", "default" in laptop.sh("ip route show table 220") and laptop.reaches("198.51.100.30"))
    check("full tunnel: DNS servers are handed out", "installing DNS server 1.1.1.1" in laptop.sh("cat /tmp/charon.log"))
    check("everything, but still not the machine", not laptop.reaches(machine, 1))
    # stands for the place where a cloud server finds its credentials
    printer.sh("ip addr add 169.254.169.254/32 dev lo; socat TCP-LISTEN:80,fork SYSTEM:'echo the credentials' >/dev/null 2>&1 &")
    server.sh("ip route add 169.254.169.254 via 198.51.100.30")
    ask = "nc -w 2 169.254.169.254 80 </dev/null || true"
    check("nor the credentials it has from its cloud", "credentials" in server.sh(ask) and "credentials" not in laptop.sh(ask)
          and laptop.reaches("169.254.169.254"))
    panel.post("/devices/warehouse/disable")
    sniffer = server.in_clear(3, "192.168.50.")
    time.sleep(0.5)
    check("a disabled site is unreachable", not laptop.reaches("192.168.50.30", 2))
    check("and what is meant for it does not leave in clear", sniffer.communicate()[0].strip() == "0")
    panel.post("/devices/warehouse/enable")
    site.strongswan()
    site.sh("sh /tmp/setup.sh")
    laptop.connect(windows_like(panel.file("laptop", "script")))
    check("Windows learns about it", asked_like_windows(laptop) == ["0.0.0.0/1", "128.0.0.0/1"])
    panel.post("/devices/laptop/mode", mode="split")
    laptop.connect(windows_like(panel.file("laptop", "script")))
    check("and when this device differs", asked_like_windows(laptop) == [PREFIX + ".0.0/16", "192.168.50.0/24"])
    laptop.connect(panel.file("laptop", "script"))
    check("one device can differ: only the VPN", "default" not in laptop.sh("ip route show table 220") and not laptop.reaches("198.51.100.30", 2))
    check("and gets no DNS servers", "installing DNS server" not in laptop.sh("cat /tmp/charon.log"))
    check("the others stay as they are", behind[0][0].sh("swanctl --terminate --ike ipsec-ui >/dev/null; swanctl --initiate --child ipsec-ui >/dev/null; ip route show table 220").startswith("default"))
    check("after a change to split tunnel, nobody is stuck without internet", "1 connection(s) closed" in server.vpn("mode", "split")
          and wait_for("the new routes", lambda: PREFIX + ".0.0/16" in behind[0][0].sh("ip route show table 220"))
          and "default" not in behind[0][0].sh("ip route show table 220") and behind[0][0].reaches(PREFIX + ".1.1"))
    server.vpn("mode", "full", "laptop")
    laptop.connect(panel.file("laptop", "script"))
    check("and the other way round, from the command line", "default" in laptop.sh("ip route show table 220") and laptop.reaches("198.51.100.30"))
    server.vpn("mode", "default", "laptop")
    panel.post("/settings/traffic", mode="split", networks="", dns="", isolate="on")
    laptop.connect(panel.file("laptop", "script"))
    check("devices kept apart do not reach each other", not laptop.reaches(PREFIX + ".1.12", 2))
    check("but still the server and the site", laptop.reaches(PREFIX + ".1.1") and laptop.reaches("192.168.50.30"))
    panel.post("/settings/traffic", mode="split", networks="", dns="")

    section("Locking out")
    phone.connect(apple_like(ike, ca))
    laptop.sh("ping -i 0.2 -c 40 %s.1.11 >/tmp/ping.log 2>&1 &" % PREFIX)
    time.sleep(1)
    sniffer = server.in_clear(4, PREFIX + ".1.")
    time.sleep(1)
    panel.post("/devices/phone/disable")
    check("what others still send to a device that is gone never leaves in clear", sniffer.communicate()[0].strip() == "0")
    check("(there was such traffic)", "bytes from" in laptop.sh("cat /tmp/ping.log"))
    panel.post("/devices/phone/enable")
    script = panel.file("laptop", "script")
    panel.post("/devices/laptop/disable")
    check("disabling closes the connection", wait_for("the kick", lambda: "laptop" not in server.vpn("status").split("CONNECTED")[1]))
    check("and keeps the device out", laptop.refused(script))
    panel.post("/devices/laptop/enable")
    check("enabling lets it in again, with the same configuration", laptop.connect(script) == PREFIX + ".1.10")
    panel.post("/devices/laptop/password")
    check("a new password closes the connection and ends the old one", laptop.refused(script))
    check("the new one works", laptop.connect(panel.file("laptop", "script")) == PREFIX + ".1.10")

    section("Setup links")
    panel.post("/devices/phone/link")
    link = re.search(r'value="https://[^"/]+(/setup/[\w-]+)"', panel.get("/devices/phone")[1]).group(1)
    visitor = Panel()
    status, text, _ = visitor.get(link)
    check("the link opens without a login", status == 200 and "phone" in text)
    android = json.loads(visitor.get(link + "/android")[1])
    check("it serves the Android profile", android["remote"]["addr"] == HOST and android["local"]["eap_id"] == "phone")
    check("and nothing else", visitor.get("/devices/phone")[1].count('name="password"') == 1 and visitor.get("/setup/guess")[0] == 404)
    panel.post("/devices/phone/link/revoke")
    check("a cancelled link is dead", visitor.get(link)[0] == 404)
    panel.post("/devices/phone/link")
    link = re.search(r'value="https://[^"/]+(/setup/[\w-]+)"', panel.get("/devices/phone")[1]).group(1)
    server.vpn("passwd", "phone")
    check("and so is one from before a new password", visitor.get(link)[0] == 404)

    section("Restart and backup")
    server.restart()
    panel = Panel()
    check("accounts survive a restart", panel.login("admin", password.group(1)))
    check("devices keep password and address", laptop.connect(panel.file("laptop", "script")) == PREFIX + ".1.10")
    # copied back by hand, everything belongs to whoever did it
    run("docker", "exec", server.id, "sh", "-c", "chown -R 1000:1000 /data && chmod -R u=rwX,go=rX /data")
    server.restart()
    check("a restored backup works, whatever the owners", Panel().login("admin", password.group(1)))
    modes = run("docker", "exec", server.id, "sh", "-c", "stat -c '%U %a' /data/config.json /data/pki /data/pki/ca.key /data/panel/accounts.json").split("\n")
    check("and is private again", modes[:4] == ["root 600", "root 700", "root 600", "ipsecui 600"])
    panel = Panel()
    panel.login("admin", password.group(1))
    threads = [threading.Thread(target=panel.post, args=("/services/restart",), kwargs={"name": name}) for name in ("strongswan", "xl2tpd") * 3]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    check("clicking restart several times does no harm", laptop.connect(panel.file("laptop", "script")) == PREFIX + ".1.10"
          and server.vpn("health").strip() == "ok" and run("docker", "exec", server.id, "pidof", "charon").count(" ") == 0)
    server.sh("kill -9 $(cat /run/ipsec-ui/web/nginx.pid)")
    time.sleep(1)
    check("so does nginx, even if its workers are still there", wait_for("the panel", Panel.up) and server.log().count("nginx exited") == 1)
    server.sh("pkill charon")
    check("strongSwan comes back by itself after a crash", wait_for("strongSwan", lambda: "strongswan   running" in server.vpn("status"), 20))
    time.sleep(2)
    check("with everything loaded", laptop.connect(panel.file("laptop", "script")) == PREFIX + ".1.10")
    panel.post("/devices/laptop/delete")
    check("a deleted device is gone", "laptop" not in server.vpn("list") and laptop.refused(script))

    section("Behind a reverse proxy")
    log = server.log()
    server.start(BEHIND_PROXY="1")
    address = json.loads(run("docker", "inspect", server.id))[0]["NetworkSettings"]["Networks"][PROJECT + "_vpn"]["IPAddress"]
    phone.connect(server.setup_script("phone"))

    def status(box, url):
        """What the login page answers, 000 if nobody does"""
        return box.sh("curl -sk -m 3 -o /dev/null -w '%%{http_code}' %s/login || true" % url)
    check("the panel speaks plain http with the proxy", wait_for("nginx", lambda: status(impostor, "http://%s:9500" % SERVER) == "200"))
    check("https inside the VPN", status(phone, "https://%s.1.1:9500" % PREFIX) == "200")
    check("where nobody gets past the proxy", status(phone, "http://%s:9500" % address) == "000" and phone.reaches(address))

    section("Log")
    log += server.log()
    check("no Python tracebacks", "Traceback" not in log)
    del printer


def apple_like(ike, ca):
    """A setup script with exactly what the .mobileconfig tells an iPhone."""
    dh = {14: "modp2048", 19: "ecp256"}[ike["IKESecurityAssociationParameters"]["DiffieHellmanGroup"]]
    pem = ssl.DER_cert_to_PEM_cert(ca)
    return """
mkdir -p /etc/swanctl/x509ca
cat > /etc/swanctl/x509ca/ca.crt <<'END'
%s
END
cat > /etc/swanctl/conf.d/apple.conf <<'END'
connections { vpn {
  version = 2
  remote_addrs = %s
  vips = 0.0.0.0
  proposals = aes256gcm16-prfsha256-%s
  local { auth = eap-mschapv2
    id = %s
    eap_id = %s }
  remote { auth = pubkey
    id = %s }
  children { vpn { remote_ts = 0.0.0.0/0
    esp_proposals = aes256gcm16-%s
    start_action = start } }
} }
secrets { eap-vpn { id = %s
  secret = "%s" } }
END
swanctl --load-all --noprompt
""" % (pem, ike["RemoteAddress"], dh, ike["LocalIdentifier"], ike["AuthName"], ike["RemoteIdentifier"], dh, ike["AuthName"], ike["AuthPassword"])


def windows_like(script):
    """The setup script for a client that does not say its name before it logs in."""
    return re.sub(r'\n *id = "[^"]*"(?=\n *eap_id)', "", script)


def asked_like_windows(box):
    """Send the DHCP message Windows sends after connecting -> the subnets in the answer."""
    message = (b"\x01\x08\x06\x00test" + bytes(4) + socket.inet_aton(box.address()) + bytes(220) + b"\x63\x82\x53\x63"
               + b"\x35\x01\x08" + b"\x37\x01\xf9" + b"\xff")
    answer = base64.b64decode(box.sh("echo %s | base64 -d | socat -T2 - UDP4-DATAGRAM:255.255.255.255:67,broadcast,bind=%s:68 | base64" % (
        base64.b64encode(message).decode(), box.address())))
    found, data = [], answer[answer.index(b"\x36\x04") + 8:-1] if answer else b""         # after the server's address
    while data:
        size = (data[0] + 7) // 8
        found.append("%s/%d" % (socket.inet_ntoa(data[1:1 + size] + bytes(4 - size)), data[0]))
        data = data[5 + size:]
    return found


def clean_up():
    for box in run("docker", "ps", "-aq", "--filter", "name=^%s-" % PROJECT).split():
        run("docker", "rm", "-f", box, check=False)
    run(*COMPOSE, "down", "--timeout", "3", check=False)
    for name in LANS:
        run("docker", "network", "rm", "%s_%s" % (PROJECT, name), check=False)
    # files in there belong to root and to the panel's user
    run("docker", "run", "--rm", "-v", "%s:/w" % WORK, "--entrypoint", "rm", CLIENT_IMAGE, "-rf", "/w/data", check=False)


def main():
    if os.environ.get("IMAGE"):
        run("docker", "tag", os.environ["IMAGE"], IMAGE)
    else:
        run("docker", "build", "-t", IMAGE, str(ROOT), timeout=1200)
    run("docker", "build", "-q", "-t", CLIENT_IMAGE, "-f", str(HERE / "client.Dockerfile"), str(HERE), timeout=600)
    clean_up()
    DATA.mkdir()
    resolve_test_host()
    crashed = None
    try:
        for name, net in LANS.items():
            run("docker", "network", "create", "--internal", "--subnet", net + ".0/24", "--gateway", net + ".254", "%s_%s" % (PROJECT, name))
        server.start()
        wait_for("the panel", Panel.up)
        tests()
    except Exception as exc:
        crashed = exc
        check("ran to the end (%s)" % str(exc).strip().splitlines()[0][:150], False)
    failed = [name for name, passed in results if not passed]
    if failed:
        print("\n---- server log ----\n" + "\n".join(server.log().splitlines()[-60:]))
    if not os.environ.get("KEEP"):
        clean_up()
        shutil.rmtree(WORK, ignore_errors=True)
    print("\n%d checks, %d failed" % (len(results), len(failed)))
    if crashed and os.environ.get("KEEP"):
        raise crashed
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

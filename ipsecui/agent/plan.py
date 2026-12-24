"""The address plan. Everything lives in one private /16, chosen to stay clear of what people
already have (home LANs, Docker, Kubernetes, WireGuard and OpenVPN defaults, cloud VPCs):

    10.86.0.0/24    the container's own Docker network
    10.86.1.0/24    IKEv2 devices       .1 = this server, .10-.199 = devices
    10.86.2.0/24    L2TP devices        same host number as over IKEv2

`VPN_PREFIX` (the first two octets) moves all of it at once.
"""
import ipaddress
import re

DEFAULT_PREFIX = "10.86"
FIRST, LAST = 10, 199           # host numbers handed out to devices
_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


class Plan:
    def __init__(self, prefix=DEFAULT_PREFIX):
        if not re.fullmatch(r"\d{1,3}\.\d{1,3}", prefix or ""):
            raise ValueError("VPN_PREFIX must be two numbers such as 10.86, not %r" % prefix)
        self.net = ipaddress.ip_network(prefix + ".0.0/16")
        if not any(self.net.subnet_of(p) for p in _PRIVATE):
            raise ValueError("VPN_PREFIX %s is not a private address range" % prefix)
        self.prefix = prefix
        self.docker = ipaddress.ip_network(prefix + ".0.0/24")
        self.ikev2 = ipaddress.ip_network(prefix + ".1.0/24")
        self.l2tp = ipaddress.ip_network(prefix + ".2.0/24")
        self.gateway = str(self.ikev2[1])
        self.l2tp_gateway = str(self.l2tp[1])

    def ikev2_address(self, number):
        return str(self.ikev2[number])

    def l2tp_address(self, number):
        return str(self.l2tp[number])

    @staticmethod
    def free_number(used):
        """The lowest free host number, or None when all of them are taken."""
        used = set(used)
        return next((n for n in range(FIRST, LAST + 1) if n not in used), None)

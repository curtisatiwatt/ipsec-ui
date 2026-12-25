"""Tells Windows what to send through the VPN.

Everybody else learns that while connecting, as part of IKEv2. Windows ignores it there and asks
with a DHCP message (DHCPINFORM) as soon as it is connected. This answers that one question and
no other: addresses and name servers come from strongSwan.
"""
import ipaddress
import socket
import threading
import time

SERVER_PORT, CLIENT_PORT = 67, 68
_COOKIE = b"\x63\x82\x53\x63"
_INFORM, _ACK = b"\x08", b"\x05"
_PADDING, _KIND, _SERVER, _ROUTES, _END = 0, 53, 54, 249, 255      # 249: Microsoft's number for RFC 3442


def options(message):
    """-> {number: value}"""
    result, rest = {}, message[240:]
    while rest and rest[0] != _END:
        if rest[0] == _PADDING:
            rest = rest[1:]
        elif len(rest) < 2:
            break
        else:
            result[rest[0]] = rest[2:2 + rest[1]]
            rest = rest[2 + rest[1]:]
    return result


def who_asks(message):
    """The address of the device, or None if this is anything but a DHCPINFORM."""
    if len(message) < 240 or message[0] != 1 or message[236:240] != _COOKIE or options(message).get(_KIND) != _INFORM:
        return None
    return socket.inet_ntoa(message[12:16])


def encode(subnets, router):
    """-> (option 249, the networks in it, those that did not fit). 255 bytes are some 30 networks. The
    standard says how to go on in a second option, but Windows reads only the last one."""
    routes, sent, left_out = b"", [], []
    # the large ones first, the VPN's own network is one of them
    nets = ipaddress.collapse_addresses(ipaddress.ip_network(s) for s in subnets)
    for net in sorted(nets, key=lambda n: n.prefixlen):
        # Another default route would lose against the one Windows has. Two halves always win.
        parts = net.subnets() if net.prefixlen == 0 else [net]
        entry = b"".join(bytes([p.prefixlen]) + p.network_address.packed[:(p.prefixlen + 7) // 8] + router for p in parts)
        fits = len(routes + entry) <= 255
        routes += entry if fits else b""
        (sent if fits else left_out).append(str(net))
    return routes, sent, left_out


def answer(message, server, routes):
    """The DHCPACK for this message"""
    def option(number, value):
        return bytes([number, len(value)]) + value
    return b"".join((
        b"\x02", message[1:3], b"\0", message[4:8], b"\0\0", message[10:12],    # type, transaction, flags
        message[12:16], bytes(12), message[28:44], bytes(192), _COOKIE,         # address, hardware address
        option(_KIND, _ACK), option(_SERVER, server), option(_ROUTES, routes), bytes([_END])))


class Dhcp(threading.Thread):
    def __init__(self, server, routes_for, log):
        """`routes_for`: address of a device -> subnets, or [] for a stranger"""
        super().__init__(daemon=True, name="dhcp")
        self.server, self.routes_for, self.log = socket.inet_aton(server), routes_for, log
        self.asked = {}                         # address -> when. Windows asks once per connection
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("", SERVER_PORT))

    def run(self):
        while True:
            try:
                message, (sender, _port) = self.sock.recvfrom(4096)
            except OSError as exc:
                self.log.write("agent", "DHCP: %s" % exc)
                time.sleep(10)
                continue
            try:
                self.respond(message, sender)
            except Exception as exc:                # the next one may be fine
                self.log.write("agent", "DHCP: %s: %s" % (type(exc).__name__, exc))

    def respond(self, message, sender):
        now = time.monotonic()
        if who_asks(message) != sender or now - self.asked.get(sender, -1) < 1:
            return
        self.asked[sender] = now                # the firewall lets only devices ask, so there are few
        subnets = self.routes_for(sender)
        if subnets:
            routes, sent, left_out = encode(subnets, self.server)
            self.sock.sendto(answer(message, self.server, routes), (sender, CLIENT_PORT))
            self.log.write("agent", "%s (Windows) sends through the VPN: %s%s" % (
                sender, ", ".join(sent), left_out and "; too many for Windows: " + ", ".join(left_out) or ""))

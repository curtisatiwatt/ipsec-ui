"""How Windows learns what goes through the VPN."""
import socket

import pytest

from ipsecui.agent import dhcp

from fakes import QuietLog


def message(kind=8, address="10.86.1.12", extra=b""):
    """What Windows 11 sends"""
    return (b"\x01\x08\x06\x00" + b"abcd" + b"\x00\x00\x80\x00" + socket.inet_aton(address) + bytes(12) + b"\x01\x02" + bytes(14)
            + bytes(192) + b"\x63\x82\x53\x63" + bytes([53, 1, kind]) + extra + b"\x3c\x08MSFT 5.0" + b"\x37\x06\x06\x2c\x2b\x01\xf9\x0f\xff" + bytes(30))


SERVER = socket.inet_aton("10.86.1.1")


def decode(data):
    """Option 249 -> the subnets"""
    found = []
    while data:
        size = (data[0] + 7) // 8
        found.append("%s/%d" % (socket.inet_ntoa(data[1:1 + size] + bytes(4 - size)), data[0]))
        assert socket.inet_ntoa(data[1 + size:5 + size]) == "10.86.1.1"
        data = data[5 + size:]
    return found


def test_only_the_one_question_is_understood():
    assert dhcp.who_asks(message()) == "10.86.1.12"
    assert dhcp.who_asks(message(extra=b"\x00\x00")) == "10.86.1.12"
    assert dhcp.who_asks(message(kind=1)) is None               # DHCPDISCOVER
    assert dhcp.who_asks(b"\x02" + message()[1:]) is None       # an answer
    for size in (0, 100, 239, 240, 241, 242):
        assert dhcp.who_asks(message()[:size]) is None


def test_answer():
    nets, sent, left_out = dhcp.encode(["10.86.0.0/16", "192.168.1.0/24", "172.16.4.128/25"], SERVER)
    answer = dhcp.answer(message(), SERVER, nets)
    assert answer[:3] == b"\x02\x08\x06" and answer[4:8] == b"abcd" and answer[28:30] == b"\x01\x02"
    assert socket.inet_ntoa(answer[12:16]) == "10.86.1.12" and answer[16:20] == bytes(4)     # no new address
    assert dhcp.options(answer)[53] == b"\x05" and set(dhcp.options(answer)) == {53, 54, 249}
    assert decode(dhcp.options(answer)[249]) == ["10.86.0.0/16", "192.168.1.0/24", "172.16.4.128/25"] == sent and not left_out


def test_everything_means_two_halves():
    assert decode(dhcp.encode(["0.0.0.0/0"], SERVER)[0]) == ["0.0.0.0/1", "128.0.0.0/1"]


def test_as_many_networks_as_windows_reads():
    nets = ["192.168.%d.0/24" % n for n in range(0, 80, 2)] + ["10.86.0.0/16"]
    data, sent, left_out = dhcp.encode(nets, SERVER)
    assert len(data) == 255 and decode(data)[0] == "10.86.0.0/16"
    assert decode(data) == sent and sorted(sent + left_out) == sorted(nets) and len(left_out) == 9
    assert dhcp.encode(["192.168.0.0/24", "192.168.1.0/24"], SERVER)[1] == ["192.168.0.0/23"]


@pytest.fixture
def server(monkeypatch):
    class Socket:
        sent = []

        def __init__(self, *_args):
            pass

        def bind(self, address):
            assert address == ("", 67)

        def sendto(self, data, address):
            self.sent.append((data, address))
    monkeypatch.setattr(dhcp.socket, "socket", Socket)
    Socket.sent = []
    return dhcp.Dhcp("10.86.1.1", {"10.86.1.12": ["10.86.0.0/16"]}.get, QuietLog())


def test_devices_only_ask_for_themselves(server):
    server.respond(message(), "10.86.1.12")
    assert [address for _data, address in server.sock.sent] == [("10.86.1.12", 68)]
    server.respond(message(address="10.86.1.13"), "10.86.1.12")
    server.respond(message(address="10.86.1.99"), "10.86.1.99")
    server.respond(b"nonsense", "10.86.1.12")
    assert len(server.sock.sent) == 1


def test_asking_all_the_time_gets_one_answer(server, monkeypatch):
    now = [100.0]
    monkeypatch.setattr(dhcp.time, "monotonic", lambda: now[0])
    for _ in range(50):
        server.respond(message(), "10.86.1.12")
    assert len(server.sock.sent) == 1 == len(server.log.tail(100))
    now[0] += 2                                                 # the next connection
    server.respond(message(), "10.86.1.12")
    assert len(server.sock.sent) == 2

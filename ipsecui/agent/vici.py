"""Minimal client for VICI, strongSwan's control protocol.
https://github.com/strongswan/strongswan/blob/master/src/libcharon/plugins/vici/README.md"""
import socket
import struct

SOCKET = "/run/charon.vici"

_CMD_REQUEST, _CMD_RESPONSE, _CMD_UNKNOWN, _EVENT_REGISTER, _EVENT_UNREGISTER, \
    _EVENT_CONFIRM, _EVENT_UNKNOWN, _EVENT = range(8)
_SECTION_START, _SECTION_END, _KEY_VALUE, _LIST_START, _LIST_ITEM, _LIST_END = range(1, 7)


class ViciError(Exception):
    pass


def _raw(value):
    if isinstance(value, bytes):
        return value
    if isinstance(value, bool):
        return b"yes" if value else b"no"
    return str(value).encode()


def _name(name):
    raw = name.encode()
    return bytes([len(raw)]) + raw


def encode(message):
    buf = b""
    for key, val in message.items():
        if val is None:
            continue
        if isinstance(val, dict):
            buf += bytes([_SECTION_START]) + _name(key) + encode(val) + bytes([_SECTION_END])
        elif isinstance(val, (list, tuple)):
            buf += bytes([_LIST_START]) + _name(key)
            for item in val:
                raw = _raw(item)
                buf += bytes([_LIST_ITEM]) + struct.pack("!H", len(raw)) + raw
            buf += bytes([_LIST_END])
        else:
            raw = _raw(val)
            buf += bytes([_KEY_VALUE]) + _name(key) + struct.pack("!H", len(raw)) + raw
    return buf


def decode(data):
    root = {}
    stack, items, pos = [root], None, 0

    def value(pos):
        size = struct.unpack_from("!H", data, pos)[0]
        return data[pos + 2:pos + 2 + size].decode(errors="replace"), pos + 2 + size

    while pos < len(data):
        kind = data[pos]
        pos += 1
        name = ""
        if kind in (_SECTION_START, _KEY_VALUE, _LIST_START):
            size = data[pos]
            name = data[pos + 1:pos + 1 + size].decode(errors="replace")
            pos += 1 + size
        if kind == _SECTION_START:
            section = {}
            stack[-1][name] = section
            stack.append(section)
        elif kind == _SECTION_END:
            stack.pop()
        elif kind == _KEY_VALUE:
            stack[-1][name], pos = value(pos)
        elif kind == _LIST_START:
            items = stack[-1][name] = []
        elif kind == _LIST_ITEM:
            text, pos = value(pos)
            items.append(text)
        elif kind == _LIST_END:
            items = None
        else:
            raise ViciError("malformed message (element type %d)" % kind)
    return root


class Vici:
    """`with Vici() as v: v.request("version")`"""

    def __init__(self, path=SOCKET, timeout=15):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        try:
            self.sock.connect(path)
        except OSError:
            self.sock.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.sock.close()

    def _send(self, kind, name, body=b""):
        packet = bytes([kind]) + _name(name) + body
        self.sock.sendall(struct.pack("!I", len(packet)) + packet)

    def _recv_exactly(self, size):
        buf = b""
        while len(buf) < size:
            chunk = self.sock.recv(size - len(buf))
            if not chunk:
                raise ViciError("strongSwan closed the connection")
            buf += chunk
        return buf

    def _recv(self):
        """-> (packet type, event name or None, message or None)"""
        size = struct.unpack("!I", self._recv_exactly(4))[0]
        data = self._recv_exactly(size)
        if data[0] == _EVENT:
            end = 2 + data[1]
            return _EVENT, data[2:end].decode(), decode(data[end:])
        if data[0] == _CMD_RESPONSE:
            return _CMD_RESPONSE, None, decode(data[1:])
        return data[0], None, None

    def request(self, command, message=None):
        self._send(_CMD_REQUEST, command, encode(message or {}))
        kind, _, reply = self._recv()
        if kind != _CMD_RESPONSE:
            raise ViciError("unknown command %r" % command)
        return reply

    def do(self, command, message=None):
        """A request that changes something: raises unless strongSwan reports success."""
        reply = self.request(command, message)
        if reply.get("success") != "yes":
            raise ViciError("%s: %s" % (command, reply.get("errmsg", "failed")))
        return reply

    def stream(self, command, event, message=None):
        """Run a command that answers with a series of events and return those events."""
        self._send(_EVENT_REGISTER, event)
        if self._recv()[0] != _EVENT_CONFIRM:
            raise ViciError("cannot register for %r" % event)
        self._send(_CMD_REQUEST, command, encode(message or {}))
        events = []
        while True:
            kind, name, reply = self._recv()
            if kind == _EVENT and name == event:
                events.append(reply)
            elif kind == _CMD_RESPONSE:
                break
            elif kind == _CMD_UNKNOWN:
                raise ViciError("unknown command %r" % command)
        self._send(_EVENT_UNREGISTER, event)
        self._recv()
        return events

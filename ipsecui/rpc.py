"""JSON over a unix socket: how the panel, which has no privileges, asks the agent, which runs
as root, to do one of a fixed set of things.

One request per connection, one line each way:

    {"cmd": "device.get", "args": {"name": "laptop"}}
    {"result": {...}}    or    {"error": "not_found", "params": {"name": "laptop"}}
"""
import json
import os
import socket
import socketserver
import struct
import sys
import traceback

MAX_REQUEST = 256 * 1024


class ApiError(Exception):
    """A refused request. `code` is stable and gets translated by the panel; `params` fill in
    its message."""

    def __init__(self, code, **params):
        super().__init__(code, params)
        self.code = code
        self.params = params

    def __str__(self):
        return self.code + ("".join(" %s=%s" % kv for kv in self.params.items()))


class Client:
    def __init__(self, path, timeout=60):
        self.path = path
        self.timeout = timeout

    def call(self, cmd, **args):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(self.path)
                sock.sendall(json.dumps({"cmd": cmd, "args": args}).encode() + b"\n")
                with sock.makefile("rb") as fh:
                    line = fh.readline()
        except TimeoutError:
            raise ApiError("timeout") from None
        except OSError as exc:
            raise ApiError("agent_down", detail=exc.strerror or str(exc)) from None
        if not line:
            raise ApiError("agent_down", detail="empty reply")
        reply = json.loads(line)
        if "error" in reply:
            raise ApiError(reply["error"], **reply.get("params", {}))
        return reply["result"]


class _Handler(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self):
        creds = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        if struct.unpack("3i", creds)[1] not in self.server.uids:
            return
        try:
            line = self.rfile.readline(MAX_REQUEST + 1)
            if not line.endswith(b"\n"):
                return
            reply = self._run(line)
            self.wfile.write(json.dumps(reply, ensure_ascii=False).encode() + b"\n")
        except (OSError, TimeoutError):
            pass

    def _run(self, line):
        try:
            req = json.loads(line)
            func = self.server.commands.get(req.get("cmd"))
            if func is None:
                raise ApiError("unknown_command")
            return {"result": func(**req.get("args", {}))}
        except ApiError as exc:
            return {"error": exc.code, "params": exc.params}
        except Exception as exc:                # a bug must not take the socket down
            traceback.print_exc(file=sys.stderr)
            return {"error": "internal", "params": {"detail": "%s: %s" % (type(exc).__name__, exc)}}


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """Serves `commands` ({name: callable}) to processes running as one of `uids`."""
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, path, commands, uids, gid):
        self.commands = commands
        self.uids = set(uids)
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        super().__init__(path, _Handler)
        os.chown(path, -1, gid)
        os.chmod(path, 0o660)

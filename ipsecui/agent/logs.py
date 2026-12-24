"""One log for every process: printed for `docker logs` and kept in memory for the panel."""
import collections
import os
import re
import socket
import sys
import threading
import time


# Every 30 seconds for every quiet device
_NOISE = re.compile(r"sending DPD request$")


class Log:
    def __init__(self, size=5000):
        self._lines = collections.deque(maxlen=size)
        self._lock = threading.Lock()

    def write(self, source, text):
        text = text.rstrip()
        if not text or _NOISE.search(text):
            return
        with self._lock:
            now = time.time()
            self._lines.append((now, source, text))
            print("%s %-10s %s" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)), source, text), flush=True)

    def tail(self, count, source=None):
        """The newest `count` lines, oldest first."""
        with self._lock:
            lines = [l for l in self._lines if source in (None, "", l[1])]
        return lines[-count:]


class Syslog(threading.Thread):
    """Just enough of a syslog daemon: pppd and xl2tpd write to /dev/log and nowhere else."""
    _FORMAT = re.compile(r"^<\d+>(?:\w{3} [ \d]\d \d\d:\d\d:\d\d )?([\w./-]+?)(?:\[\d+\])?: ?(.*)$", re.S)

    def __init__(self, log, path="/dev/log"):
        super().__init__(daemon=True, name="syslog")
        self.log = log
        if os.path.lexists(path):
            os.unlink(path)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.sock.bind(path)
        os.chmod(path, 0o600)

    def run(self):
        while True:
            try:
                text = self.sock.recv(8192).decode(errors="replace").rstrip("\0\n")
            except OSError as exc:
                print("syslog: %s" % exc, file=sys.stderr)
                return
            match = self._FORMAT.match(text)
            self.log.write(match.group(1) if match else "syslog", match.group(2) if match else text)

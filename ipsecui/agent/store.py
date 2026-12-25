"""The configuration: one JSON file, readable by root only.

Everything else (certificates aside) is derived from it at start-up, so backing up means copying
the data directory and restoring means putting it back.
"""
import contextlib
import copy
import json
import os
import secrets
import string
import threading

SCHEMA = 1
_ALNUM = string.ascii_letters + string.digits


def token(length):
    """Random letters and digits: every router's web form accepts them."""
    return "".join(secrets.choice(_ALNUM) for _ in range(length))


def fresh(mode="full"):
    return {
        "version": SCHEMA,
        "host": "",                 # what devices dial; empty until the first-run setup is done
        "vpn_name": "IPsec VPN",    # how the connection is called on the devices
        "mode": mode,               # full: all traffic, split: only VPN traffic. Devices may differ
        "networks": [],             # more subnets behind this server that devices may reach
        "dns": [],                  # DNS servers pushed to devices
        "isolate": False,           # keep devices from reaching each other
        "l2tp": {"enabled": True, "psk": token(32)},
        "devices": {},              # name -> see Engine.device_add
    }


def write_private(path, data, gid=None):
    """Atomically replace `path`; it is never readable by others, not even for a moment. With
    `gid`, that group may read it too."""
    tmp = "%s.tmp" % path
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as fh:
        if gid is not None:
            os.fchown(fd, -1, gid)
            os.fchmod(fd, 0o640)
        fh.write(data if isinstance(data, bytes) else data.encode())
        fh.flush()
        os.fsync(fd)
    os.replace(tmp, path)


class Store:
    def __init__(self, path, mode="full"):
        """`mode`: what a new configuration starts with."""
        self.path = path
        self.lock = threading.RLock()
        try:
            with open(path) as fh:
                self.data = json.load(fh)
        except FileNotFoundError:
            self.data = fresh(mode)
            self._save()
        except ValueError as exc:
            raise SystemExit("%s is damaged (%s). Restore it from a backup." % (path, exc)) from None
        if self.data["version"] > SCHEMA:
            raise SystemExit("%s was written by a newer version of ipsec-ui" % path)

    def _save(self):
        write_private(self.path, json.dumps(self.data, ensure_ascii=False, indent=1) + "\n")

    @contextlib.contextmanager
    def edit(self):
        """`with store.edit() as cfg:` saves on success and rolls back when the block raises."""
        with self.lock:
            before = copy.deepcopy(self.data)
            try:
                yield self.data
                self._save()
            except BaseException:
                self.data = before
                raise

    def snapshot(self):
        with self.lock:
            return copy.deepcopy(self.data)

"""Who may log in to the panel, and the links that let a device set itself up.

Two small JSON files that belong to the panel's own user. VPN devices are the agent's business.
"""
import contextlib
import fcntl
import json
import os
import secrets
import time

from werkzeug.security import check_password_hash, generate_password_hash

from .. import names

DATA_DIR = os.environ.get("IPSECUI_PANEL_DATA", "/data/panel")
MIN_PASSWORD = 10
ROLES = ("admin", "user")
LINK_SECONDS = 24 * 3600


def _write(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fd)
    os.replace(tmp, path)


class _JsonFile:
    """A dict in a file. Panel and command line may write at the same time, hence the lock."""

    def __init__(self, path):
        self.path = path

    def read(self):
        try:
            with open(self.path) as fh:
                return json.load(fh)
        except FileNotFoundError:
            return {}

    @contextlib.contextmanager
    def edit(self):
        lock = os.open(os.path.dirname(self.path), os.O_RDONLY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            data = self.read()
            yield data
            _write(self.path, json.dumps(data, ensure_ascii=False, indent=1).encode())
        finally:
            os.close(lock)


class Accounts:
    """login -> {"name", "role", "hash", "ver", "created", "created_by", "last_login", "last_ip"}

    `ver` changes with the password or the role; sessions carry it, so they end at once."""

    def __init__(self, directory=None):
        self.file = _JsonFile(os.path.join(directory or DATA_DIR, "accounts.json"))

    def all(self):
        return self.file.read()

    def get(self, login):
        return self.all().get(login)

    def verify(self, login, password):
        account = self.get(login)
        # hash something either way, so that timing does not tell which logins exist
        known = account["hash"] if account else _DUMMY_HASH
        return account if check_password_hash(known, password) and account else None

    def update(self, login, *, password=None, role=None, name=None, created_by="", create=False, **fields):
        with self.file.edit() as accounts:
            account = accounts.get(login)
            if account is None:
                if not create:
                    raise KeyError(login)
                account = accounts[login] = {
                    "name": "", "role": "user", "hash": "", "ver": "", "created": int(time.time()),
                    "created_by": created_by, "last_login": 0, "last_ip": ""}
            if password is not None:
                account["hash"] = generate_password_hash(password)
                account["ver"] = secrets.token_hex(8)
                account.pop("initial", None)
            if role is not None and role != account["role"]:
                account["role"] = role
                account["ver"] = secrets.token_hex(8)
            if name is not None:
                account["name"] = name
            account.update(fields)
            return account

    def delete(self, login):
        with self.file.edit() as accounts:
            accounts.pop(login, None)

    def admins(self):
        return [login for login, a in self.all().items() if a["role"] == "admin"]

    def bootstrap(self, environ):
        """First start: create "admin" -> its password if it was generated here, else None."""
        if self.all():
            return None
        password = environ.get("ADMIN_PASSWORD", "")
        if password and len(password) < MIN_PASSWORD:
            print("ADMIN_PASSWORD is shorter than %d characters and was ignored." % MIN_PASSWORD, flush=True)
            password = ""
        generated = None if password else secrets.token_urlsafe(12)
        self.update("admin", password=password or generated, role="admin", create=True)
        if generated:
            self.update("admin", initial=True)      # the panel suggests changing it
        return generated


class SetupLinks:
    """One link per device: whoever opens it can install the device's configuration, no login
    needed. Links expire after a day."""

    def __init__(self, directory=None):
        self.file = _JsonFile(os.path.join(directory or DATA_DIR, "links.json"))

    def create(self, device):
        token = secrets.token_urlsafe(24)
        with self.file.edit() as links:
            self._prune(links)
            for old in [t for t, link in links.items() if link["device"] == device]:
                del links[old]
            links[token] = {"device": device, "expires": int(time.time()) + LINK_SECONDS}
        return token

    @staticmethod
    def _prune(links):
        for token in [t for t, link in links.items() if link["expires"] < time.time()]:
            del links[token]

    def device(self, token):
        """The device a valid link belongs to, or None."""
        link = self.file.read().get(token)
        return link["device"] if link and link["expires"] > time.time() else None

    def current(self, device):
        """(token, expiry time) of a device's link, or None."""
        for token, link in self.file.read().items():
            if link["device"] == device and link["expires"] > time.time():
                return token, link["expires"]
        return None

    def revoke(self, device):
        with self.file.edit() as links:
            for old in [t for t, link in links.items() if link["device"] == device]:
                del links[old]


def session_secret(directory=None):
    path = os.path.join(directory or DATA_DIR, "session.key")
    if not os.path.exists(path):
        _write(path, secrets.token_bytes(48))
    with open(path, "rb") as fh:
        return fh.read()


def password_problem(password, again):
    """-> "short", "differ" or None"""
    if len(password) < MIN_PASSWORD:
        return "short"
    return "differ" if password != again else None


def valid_login(login):
    return names.valid_login(login)


_DUMMY_HASH = generate_password_hash(secrets.token_hex(8))

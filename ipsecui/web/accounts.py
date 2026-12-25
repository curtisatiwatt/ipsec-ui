"""Who may log in to the panel, and the links that let a device set itself up.

Two small JSON files that belong to the panel's own user. VPN devices are the agent's business.
"""
import contextlib
import fcntl
import hashlib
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
    """login -> {"name", "role", "hash", "ver", "created", "created_by", "last_login", "last_ip", "ended"}

    `ver` changes with the password or the role; sessions carry it, so they end at once. `ended`: the
    sessions somebody logged out of, {id: until when their cookies would have been good}."""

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
                self._somebody_in_charge(accounts)
            if name is not None:
                account["name"] = name
            account.update(fields)
            return account

    def delete(self, login):
        with self.file.edit() as accounts:
            accounts.pop(login, None)
            self._somebody_in_charge(accounts)

    @staticmethod
    def _somebody_in_charge(accounts):
        """Looked at while the file is locked: two administrators may be removing each other."""
        if not any(a["role"] == "admin" for a in accounts.values()):
            raise ValueError("the last administrator stays")

    def end_session(self, login, ident, until):
        """Logged out: a copy of the cookie must not work any longer than the cookie."""
        with self.file.edit() as accounts:
            if login in accounts:
                ended = accounts[login].get("ended", {})
                accounts[login]["ended"] = {**{i: end for i, end in ended.items() if end > time.time()}, ident: until}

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
    needed. Links expire after a day, and with the password they were made for."""

    def __init__(self, directory=None):
        self.file = _JsonFile(os.path.join(directory or DATA_DIR, "links.json"))

    @staticmethod
    def _seal(device):
        """Another one after every change of the password, and when a device was deleted and added again.
        That can happen on the command line, which knows nothing of these links."""
        return hashlib.sha256(("%(created)s %(password)s" % device).encode()).hexdigest()[:16]

    def create(self, device):
        """`device`: with its password, as the agent describes it"""
        token = secrets.token_urlsafe(24)
        with self.file.edit() as links:
            self._prune(links)
            for old in [t for t, link in links.items() if link["device"] == device["name"]]:
                del links[old]
            links[token] = {"device": device["name"], "seal": self._seal(device), "expires": int(time.time()) + LINK_SECONDS}
        return token

    @staticmethod
    def _prune(links):
        for token in [t for t, link in links.items() if link["expires"] < time.time()]:
            del links[token]

    def name(self, token):
        """The name of the device this link was made for, or None."""
        return self.file.read().get(token, {}).get("device")

    def current(self, device):
        """(token, expiry time) of a device's link, or None if it has none that works."""
        if device["disabled"] or "password" not in device:
            return None
        for token, link in self.file.read().items():
            if (link["device"], link.get("seal")) == (device["name"], self._seal(device)) and link["expires"] > time.time():
                return token, link["expires"]
        return None

    def revoke(self, name):
        with self.file.edit() as links:
            for old in [t for t, link in links.items() if link["device"] == name]:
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

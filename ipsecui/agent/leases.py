"""Fixed VPN addresses for IKEv2 devices, through strongSwan's attr-sql plugin.

The plugin looks the login name up in a small SQLite database and hands out the address it finds
there. The database is rebuilt from the configuration at every start, so it lives in /run.
"""
import contextlib
import ipaddress
import os
import pwd
import sqlite3

POOLS = {"full": 1, "split": 2}     # by what goes through the VPN: DNS servers belong to a pool
CHARON_USER = "ipsec"               # what strongSwan runs as once it has started
_FQDN, _USER_FQDN = 2, 3            # strongSwan's identity types for "name" and "name@domain"
_DNS, _DNS_DOMAIN = 3, 25           # IKEv2 configuration attributes: INTERNAL_IP4_DNS, INTERNAL_DNS_DOMAIN

_SCHEMA = """
CREATE TABLE identities (
  id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, type INTEGER NOT NULL, data BLOB NOT NULL,
  UNIQUE (type, data));
CREATE TABLE pools (
  id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
  start BLOB NOT NULL, end BLOB NOT NULL, timeout INTEGER NOT NULL);
CREATE TABLE addresses (
  id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, pool INTEGER NOT NULL, address BLOB NOT NULL,
  identity INTEGER NOT NULL DEFAULT 0, acquired INTEGER NOT NULL DEFAULT 0,
  released INTEGER NOT NULL DEFAULT 1);
CREATE INDEX addresses_identity ON addresses (identity);
CREATE TABLE leases (
  id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, address INTEGER NOT NULL, identity INTEGER NOT NULL,
  acquired INTEGER NOT NULL, released INTEGER NOT NULL);
CREATE TABLE attribute_pools (id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);
CREATE TABLE attributes (
  id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, identity INTEGER NOT NULL DEFAULT 0,
  pool INTEGER NOT NULL DEFAULT 0, type INTEGER NOT NULL, value BLOB NOT NULL);

-- The plugin hands an address out only while its last lease is marked released. A phone that
-- comes back before its old session has timed out would then get no address at all, so a lease
-- never counts as taken: the new session gets the same address and replaces the old one.
CREATE TRIGGER always_available AFTER UPDATE OF released ON addresses WHEN NEW.released = 0
BEGIN UPDATE addresses SET released = 1 WHERE id = NEW.id; END;

-- strongSwan ignores case when it checks a login, the plugin does not when it looks for the
-- address. "Phone" is the same device as "phone": give the new spelling the same address.
CREATE TRIGGER any_spelling AFTER INSERT ON identities
BEGIN
  INSERT INTO addresses (pool, address, identity)
  SELECT a.pool, a.address, NEW.id FROM addresses a JOIN identities i ON i.id = a.identity
  WHERE i.id != NEW.id AND i.type = NEW.type
    AND lower(CAST(i.data AS TEXT)) = lower(CAST(NEW.data AS TEXT)) LIMIT 1;
END;
"""


def _packed(address):
    return ipaddress.ip_address(address).packed


class Leases:
    def __init__(self, directory, plan):
        self.dir = directory                    # SQLite puts its journal next to the database
        self.path = os.path.join(directory, "leases.db")
        self.plan = plan

    def create(self):
        """Start with an empty database (before strongSwan opens it)."""
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        for leftover in os.listdir(self.dir):
            os.unlink(os.path.join(self.dir, leftover))
        os.close(os.open(self.path, os.O_CREAT | os.O_EXCL, 0o600))
        if os.geteuid() == 0:
            user = pwd.getpwnam(CHARON_USER)
            for path in (self.dir, self.path):
                os.chown(path, user.pw_uid, user.pw_gid)
        with self._open() as db:
            db.executescript(_SCHEMA)
            for name, number in POOLS.items():
                db.execute("INSERT INTO pools (id, name, start, end, timeout) VALUES (?, ?, ?, ?, 0)",
                           (number, name, _packed(self.plan.ikev2_address(1)), _packed(self.plan.ikev2_address(254))))
                db.execute("INSERT INTO attribute_pools (id, name) VALUES (?, ?)", (number, name))

    @contextlib.contextmanager
    def _open(self):
        with contextlib.closing(sqlite3.connect(self.path, timeout=15)) as db, db:
            yield db

    def sync(self, devices, dns):
        """devices: {login name: (host number, mode)}, dns: {mode: servers}"""
        with self._open() as db:
            db.execute("DELETE FROM addresses")
            db.execute("DELETE FROM attributes")
            db.execute("DELETE FROM identities")
            for name, (number, mode) in devices.items():
                identity = db.execute("INSERT INTO identities (type, data) VALUES (?, ?)",
                                      (_USER_FQDN if "@" in name else _FQDN, name.encode())).lastrowid
                db.execute("INSERT INTO addresses (pool, address, identity) VALUES (?, ?, ?)",
                           (POOLS[mode], _packed(self.plan.ikev2_address(number)), identity))
            for mode, servers in dns.items():
                attributes = [(_DNS, _packed(server)) for server in servers]
                if servers and mode == "split":
                    # Apple devices ask them only for names in these domains. Every name is in the empty one.
                    attributes.append((_DNS_DOMAIN, b""))
                db.executemany("INSERT INTO attributes (pool, type, value) VALUES (?, ?, ?)",
                               [(POOLS[mode], *attribute) for attribute in attributes])

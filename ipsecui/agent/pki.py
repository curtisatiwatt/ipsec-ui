"""A private certificate authority with two leaf certificates: one for the VPN, one for the
panel's HTTPS. Devices get the CA certificate with their configuration.

The leaves are short-lived and renew themselves; devices only ever look at the CA.
"""
import calendar
import os
import re
import secrets
import subprocess
import time

from ..names import is_ip
from .store import write_private

CA_DAYS = 20 * 365
LEAF_DAYS = 800                 # Apple refuses HTTPS certificates that live longer than 825 days
RENEW_BEFORE = 60 * 86400       # seconds
KEY = ["genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"]


def openssl(*args, stdin=None):
    res = subprocess.run(["openssl", *args], input=stdin, capture_output=True, text=True, timeout=300)
    if res.returncode != 0:
        raise RuntimeError("openssl %s: %s" % (args[0], res.stderr.strip()))
    return res.stdout


def san(names):
    """subjectAltName entries. An address is listed as a DNS name too: Windows looks there."""
    entries = []
    for name in names:
        if is_ip(name):
            entries.append("IP:" + name)
        entries.append("DNS:" + name)
    return entries


class Pki:
    def __init__(self, directory):
        self.dir = directory
        os.makedirs(directory, mode=0o700, exist_ok=True)
        self.ca_crt, self.ca_key = self.path("ca.crt"), self.path("ca.key")

    def path(self, name):
        return os.path.join(self.dir, name)

    def read(self, name):
        with open(self.path(name)) as fh:
            return fh.read()

    def ensure_ca(self):
        """Create the CA on first start. Its name is unique per installation, so that two
        servers' certificates can be told apart in a device's certificate list."""
        if os.path.exists(self.ca_crt) and os.path.exists(self.ca_key):
            return False
        name = "IPsec UI CA " + secrets.token_hex(3).upper()
        write_private(self.ca_key, openssl(*KEY))
        crt = openssl("req", "-x509", "-new", "-key", self.ca_key, "-sha256", "-days", str(CA_DAYS),
                      "-subj", "/CN=" + name,
                      "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                      "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                      "-addext", "subjectKeyIdentifier=hash")
        write_private(self.ca_crt, crt)
        return True

    def ca_name(self):
        out = openssl("x509", "-in", self.ca_crt, "-noout", "-subject", "-nameopt", "multiline,utf8")
        return re.search(r"commonName\s*=\s*(.+)", out).group(1).strip()

    def expires(self, name):
        """When a certificate ends, as a Unix timestamp."""
        text = openssl("x509", "-in", self.path(name + ".crt"), "-noout", "-enddate").split("=", 1)[1].strip()
        return calendar.timegm(time.strptime(text, "%b %d %H:%M:%S %Y GMT"))

    def _usable(self, name, entries):
        crt, key = self.path(name + ".crt"), self.path(name + ".key")
        if not (os.path.exists(crt) and os.path.exists(key)):
            return False
        try:
            openssl("verify", "-CAfile", self.ca_crt, crt)
            openssl("x509", "-in", crt, "-noout", "-checkend", str(RENEW_BEFORE))
            text = openssl("x509", "-in", crt, "-noout", "-ext", "subjectAltName")
            if openssl("x509", "-in", crt, "-noout", "-pubkey") != openssl("pkey", "-in", key, "-pubout"):
                return False                    # only one of the two came back from a backup
        except RuntimeError:
            return False
        found = {e.strip().replace("IP Address:", "IP:") for e in text.split("\n", 1)[-1].split(",")}
        return found == set(entries)

    def ensure_leaf(self, name, hosts):
        """Issue <name>.crt/.key for `hosts` (the first one becomes the common name) unless a
        good one is there already. Returns True when it issued one."""
        entries = san(hosts)
        if self._usable(name, entries):
            return False
        key = openssl(*KEY)
        csr = openssl("req", "-new", "-key", "/dev/stdin", "-subj", "/CN=" + hosts[0], stdin=key)
        extensions = self.path(name + ".ext")
        # 1.3.6.1.5.5.8.2.2 = ikeIntermediate, which older IKEv2 clients insist on
        write_private(extensions, "\n".join([
            "basicConstraints=critical,CA:FALSE",
            "keyUsage=critical,digitalSignature,keyEncipherment",
            "extendedKeyUsage=serverAuth,1.3.6.1.5.5.8.2.2",
            "subjectKeyIdentifier=hash",
            "authorityKeyIdentifier=keyid",
            "subjectAltName=" + ",".join(entries)]) + "\n")
        try:
            crt = openssl("x509", "-req", "-sha256", "-days", str(LEAF_DAYS), "-CA", self.ca_crt,
                          "-CAkey", self.ca_key, "-set_serial", "0x" + secrets.token_hex(16),
                          "-extfile", extensions, stdin=csr)
        finally:
            os.unlink(extensions)
        write_private(self.path(name + ".key"), key)
        write_private(self.path(name + ".crt"), crt)
        return True

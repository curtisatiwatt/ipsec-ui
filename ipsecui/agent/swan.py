"""Keeps strongSwan in step with the configuration, over VICI.

Nothing is written to swanctl.conf. Adding a device is one "load-shared" message, and connected
devices never notice.

The server never starts rekeying. Devices do that themselves, with settings they understand:
Windows, Apple devices and many routers drop the connection when the server's idea of it differs.

    ikev2            computers, phones, IKEv2 routers: log in with name + password (EAP-MSCHAPv2)
    ikev2-<name>     the same for a device that has its own idea of what goes through the VPN
    windows[-<name>] both again, for those who introduce themselves with their IP address instead of
                     a name. Windows does, and it needs to send a broadcast: see dhcp.py
    l2tp             the IPsec half of L2TP/IPsec: shared key, transport mode, xl2tpd behind it
    site-<name>      routers that connect their whole LAN: one key per router
"""
import time

from .vici import Vici, ViciError

DEVICES, WINDOWS, SITE = "ikev2", "windows", "site-"

# Strongest first. No SHA-1 and no 1024-bit groups: Windows gets proper settings from our script.
_IKE = ["chacha20poly1305-aes256gcm16-aes128gcm16-prfsha384-prfsha256-curve25519-ecp256-ecp384-modp3072-modp2048",
        "aes256-aes128-sha384-sha256-curve25519-ecp256-ecp384-modp3072-modp2048"]
# Without and with a DH group: Windows renews its keys without one, others with.
_ESP = ["chacha20poly1305-aes256gcm16-aes128gcm16",
        "aes256-aes128-sha256",
        "chacha20poly1305-aes256gcm16-aes128gcm16-curve25519-ecp256-ecp384-modp3072-modp2048",
        "aes256-aes128-sha256-curve25519-ecp256-ecp384-modp3072-modp2048"]

# Routers offer less.
_SITE_IKE = ["aes256gcm16-aes128gcm16-prfsha384-prfsha256-ecp256-ecp384-curve25519-modp3072-modp2048",
             "aes256-aes128-sha256-sha384-sha512-sha1-ecp256-ecp384-curve25519-modp4096-modp3072-modp2048"]
_SITE_ESP = ["aes256gcm16-aes128gcm16",
             "aes256-aes128-sha256-sha384-sha512-sha1",
             "aes256gcm16-aes128gcm16-ecp256-ecp384-curve25519-modp4096-modp3072-modp2048",
             "aes256-aes128-sha256-sha384-sha512-sha1-ecp256-ecp384-curve25519-modp4096-modp3072-modp2048"]

# L2TP exists for old equipment, so old algorithms come last instead of not at all.
_L2TP_IKE = ["aes256-aes128-sha256-sha1-ecp256-modp2048-modp1024", "3des-sha1-modp2048-modp1024"]
_L2TP_ESP = ["aes256-aes128-sha256-sha1", "aes256gcm16-aes128gcm16", "3des-sha1",
             "aes256-aes128-sha256-sha1-modp2048-modp1024"]


def site_server_id(host, is_ip):
    """How the server introduces itself to site-to-site routers.

    strongSwan accepts every shared key that matches either end's identity. The L2TP key is known
    to every L2TP user and belongs to the server's IP address, so sites must talk to a different
    identity, or anyone holding the L2TP key could pose as a site."""
    return "ipsec-ui" if is_ip else host


_CLIENT_REKEYS = {"rekey_time": "0s"}


class Swan:
    def __init__(self):
        self._sent = {}             # what strongSwan got from us, to leave alone what did not change

    @staticmethod
    def wait_until_up(timeout=20):
        deadline = time.monotonic() + timeout
        while True:
            try:
                with Vici() as vici:
                    return vici.request("version")
            except (OSError, ViciError):
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.1)

    # ------------------------------------------------------------------ configuration
    def sync(self, *, host, certificate, key, ca, mode, routes, devices, sites, l2tp):
        """Make strongSwan match. `mode`: what goes through the VPN unless a device says otherwise,
        `routes`: {mode: subnets}, `devices`: {name: {"password", "mode"}}, `sites`: {name: {"key",
        "lan", "server_id", "reach"}}, `l2tp`: {"id", "psk"} or None."""
        conns = {}
        secrets = {}
        if host:
            for name, device in devices.items():
                secrets["device-" + name] = {"type": "EAP", "data": device["password"], "owners": [name]}
                if device["mode"] != mode:
                    conns.update(self._device_conns(host, certificate, device["mode"], routes[device["mode"]], name))
            for name, site in sites.items():
                conns[SITE + name] = self._site_conn(name, site)
                secrets[SITE + name] = {"type": "IKE", "data": site["key"], "owners": [name]}
            if l2tp:
                conns["l2tp"] = self._l2tp_conn(l2tp["id"])
                secrets["l2tp"] = {"type": "IKE", "data": l2tp["psk"], "owners": [l2tp["id"]]}
            conns.update(self._device_conns(host, certificate, mode, routes[mode]))

        with Vici() as vici:
            if host:
                vici.do("load-cert", {"type": "X509", "flag": "CA", "data": ca})
                keep = vici.do("load-key", {"type": "any", "data": key})["id"]
                for old in vici.request("get-keys").get("keys", []):
                    if old != keep:
                        vici.do("unload-key", {"id": old})
            present = set(vici.request("get-shared").get("keys", []))
            for ident in present - set(secrets):
                vici.do("unload-shared", {"id": ident})
            for ident, secret in secrets.items():
                if ident not in present or self._sent.get(ident) != secret:
                    vici.do("load-shared", {"id": ident, **secret})
            present = set(vici.request("get-conns").get("conns", []))
            # strongSwan tries them in the order they were loaded, and goes on to the next one when it
            # learns that the login name does not fit. Those for everybody have to be the last.
            newcomers = {n for n in conns if n.startswith((DEVICES + "-", WINDOWS + "-"))} - present
            for name in present - set(conns) | (present & {DEVICES, WINDOWS} if newcomers else set()):
                vici.do("unload-conn", {"name": name})
                present.discard(name)
            for name, conn in conns.items():
                if name not in present or self._sent.get(("conn", name)) != conn:
                    vici.do("load-conn", {name: conn})
        self._sent = {**secrets, **{("conn", name): conn for name, conn in conns.items()}}

    @staticmethod
    def _device_conns(host, certificate, mode, routes, name=""):
        """-> {name: connection} for one device, or for everybody"""
        child = {"local_ts": routes, "esp_proposals": _ESP, "dpd_action": "clear", **_CLIENT_REKEYS}
        conn = {
            "version": "2",
            "proposals": _IKE,
            "pools": [mode],                # see leases.py
            "send_cert": "always",
            "unique": "replace",            # one session per device; see leases.py
            "fragmentation": "yes",
            "mobike": "yes",
            "dpd_delay": "30s",
            **_CLIENT_REKEYS,
            "local": {"auth": "pubkey", "certs": [certificate], "id": host},
            "remote": {"auth": "eap-mschapv2", "eap_id": name or "%any"},
            "children": {"ikev2": child},
        }
        windows = {**conn, "remote": {**conn["remote"], "id": "0.0.0.0/0"}}
        if mode == "split":
            windows["children"] = {"ikev2": {**child, "local_ts": routes + ["255.255.255.255/32"]}}
        suffix = "-" + name if name else ""
        return {WINDOWS + suffix: windows, DEVICES + suffix: conn}

    @staticmethod
    def _site_conn(name, site):
        return {
            "version": "2",
            "proposals": _SITE_IKE,
            "unique": "replace",
            "fragmentation": "yes",
            "dpd_delay": "30s",
            **_CLIENT_REKEYS,
            "local": {"auth": "psk", "id": site["server_id"]},
            "remote": {"auth": "psk", "id": name},
            "children": {SITE + name: {
                "local_ts": site["reach"],
                "remote_ts": site["lan"],
                "esp_proposals": _SITE_ESP,
                "dpd_action": "clear",
                **_CLIENT_REKEYS,
            }},
        }

    @staticmethod
    def _l2tp_conn(server_id):
        return {
            "version": "1",
            "proposals": _L2TP_IKE,
            "unique": "never",
            **_CLIENT_REKEYS,
            "reauth_time": "0s",
            "dpd_delay": "30s",
            "local": {"auth": "psk", "id": server_id},
            "remote": {"auth": "psk"},
            "children": {"l2tp": {
                "mode": "transport",
                "local_ts": ["dynamic[udp/1701]"],
                "remote_ts": ["dynamic[udp]"],
                "esp_proposals": _L2TP_ESP,
                "dpd_action": "clear",
                **_CLIENT_REKEYS,
            }},
        }

    # ------------------------------------------------------------------ sessions
    @staticmethod
    def sessions():
        """One dict per established IKE_SA."""
        result = []
        with Vici() as vici:
            events = vici.stream("list-sas", "list-sa")
        for event in events:
            for conn, sa in event.items():
                # not: half-open handshakes (scanners, logins in progress), SAs being replaced
                if sa.get("state") not in ("ESTABLISHED", "REKEYING"):
                    continue
                children = list((sa.get("child-sas") or {}).values())
                first = children[0] if children else {}
                cipher = first.get("encr-alg", "")
                if first.get("encr-keysize"):
                    cipher += "-" + first["encr-keysize"]
                if conn.startswith(SITE):
                    # not the router's ID, which may be spelled differently
                    kind, name, address = "site", conn[len(SITE):], first.get("remote-ts") or []
                elif conn == "l2tp":
                    kind, name, address = "l2tp", "", []
                else:
                    # remote-eap-id is only listed when it differs from remote-id: Apple devices
                    # send the login name as both
                    kind, name = "ikev2", sa.get("remote-eap-id") or sa.get("remote-id", "")
                    address = sa.get("remote-vips") or []
                result.append({
                    "id": sa.get("uniqueid", ""), "kind": kind, "device": name,
                    "address": ", ".join(address), "remote": sa.get("remote-host", ""),
                    "seconds": int(sa.get("established") or 0), "cipher": cipher,
                    "everything": kind == "ikev2" and "0.0.0.0/0" in (first.get("local-ts") or []),
                    "rx": sum(int(c.get("bytes-in") or 0) for c in children),
                    "tx": sum(int(c.get("bytes-out") or 0) for c in children),
                })
        return result

    @staticmethod
    def terminate(ike_id):
        """Tells the other end once and does not wait: it may be long gone."""
        with Vici() as vici:
            vici.request("terminate", {"ike-id": ike_id, "force": "yes"})

    @staticmethod
    def version():
        try:
            with Vici(timeout=5) as vici:
                return vici.request("version").get("version", "")
        except (OSError, ViciError):
            return ""

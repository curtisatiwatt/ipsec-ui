import json
import os
import sqlite3
import stat

import pytest

from ipsecui.agent.leases import Leases
from ipsecui.agent.plan import Plan
from ipsecui.rpc import ApiError


def refused(code, call, *args, **kwargs):
    with pytest.raises(ApiError) as info:
        call(*args, **kwargs)
    assert info.value.code == code
    return info.value


def session(ident, kind, device, remote="198.51.100.1", rx=0, tx=0, everything=False):
    return {"id": ident, "kind": kind, "device": device, "address": "", "remote": remote, "seconds": 60, "cipher": "AES", "rx": rx, "tx": tx,
            "everything": everything}


# ------------------------------------------------------------------ devices
def test_devices_get_the_lowest_free_address(server):
    assert [server.device_add(n)["ikev2_address"] for n in ("a", "b", "c")] == ["10.86.1.10", "10.86.1.11", "10.86.1.12"]
    server.device_delete("b")
    new = server.device_add("d")
    assert (new["ikev2_address"], new["l2tp_address"]) == ("10.86.1.11", "10.86.2.11")


def test_names_are_unique_whatever_the_case(server):
    server.device_add("Laptop")
    refused("exists", server.device_add, "laptop")
    refused("bad_name", server.device_add, "no spaces")
    refused("bad_password", server.device_add, "x", password='quote"inside')


def test_all_addresses_in_use(server):
    with server.store.edit() as cfg:
        for number in range(10, 200):
            cfg["devices"]["d%d" % number] = {"kind": "client", "number": number, "password": "x" * 8, "disabled": False,
                                              "note": "", "created": 0, "created_by": ""}
    assert refused("full", server.device_add, "one-more").params == {"size": 190}


def test_what_strongswan_gets(server):
    server.device_add("laptop", password="secret-password")
    server.device_add("depot", kind="site", lan="192.168.50.0/24")
    server.device_add("shop", kind="site", lan="192.168.60.0/24 192.168.61.0/24")
    loaded = server.swan.loaded
    assert loaded["devices"] == {"laptop": {"password": "secret-password", "mode": "full"}}
    assert loaded["routes"] == {"full": ["0.0.0.0/0"], "split": ["10.86.0.0/16", "192.168.50.0/24", "192.168.60.0/24", "192.168.61.0/24"]}
    assert loaded["sites"]["depot"]["reach"] == ["10.86.0.0/16", "192.168.60.0/24", "192.168.61.0/24"]
    assert len({loaded["sites"]["depot"]["key"], loaded["sites"]["shop"]["key"], loaded["l2tp"]["psk"]}) == 3


def test_sites_never_share_an_identity_with_l2tp(engine):
    """Otherwise the L2TP key, which every L2TP user knows, would let them pose as a site."""
    for host in ("203.0.113.10", "vpn.example.invalid"):            # an address, and a name that does not resolve
        engine.settings_update(host=host)
        if "s" not in engine.store.data["devices"]:
            engine.device_add("s", kind="site", lan="192.168.50.0/24")
        assert engine.swan.loaded["sites"]["s"]["server_id"] != engine.swan.loaded["l2tp"]["id"]


def test_routers_have_plain_names(server):
    refused("bad_site_name", server.device_add, "depot@berlin", kind="site", lan="192.168.50.0/24")
    server.device_add("bob@berlin")


def test_lans_must_not_overlap(server):
    server.settings_update(networks="192.168.1.0/24")
    refused("lan_missing", server.device_add, "s", kind="site", lan="")
    refused("bad_network", server.device_add, "s", kind="site", lan="router")
    for lan in ("10.86.9.0/24", "192.168.0.0/16", "172.16.0.0/24 172.16.0.128/25"):
        refused("overlap", server.device_add, "s", kind="site", lan=lan)
    server.device_add("s", kind="site", lan="192.168.50.0/24")
    refused("overlap", server.device_add, "t", kind="site", lan="192.168.50.128/25")
    refused("overlap", server.settings_update, networks="192.168.50.0/24")
    server.device_update("s", lan="192.168.50.0/25")                # its own old subnet does not count


def test_a_refused_change_leaves_nothing_behind(server):
    before = json.dumps(server.store.data)
    refused("overlap", server.device_add, "s", kind="site", lan="10.86.0.0/24")
    refused("bad_address", server.settings_update, mode="full", dns="not an address")
    assert json.dumps(server.store.data) == before
    with open(server.store.path) as fh:
        assert json.load(fh) == server.store.data


def test_disabling_locks_out_and_kicks(server):
    server.device_add("phone")
    server.swan.connected = [session("4", "ikev2", "phone"), session("5", "ikev2", "other")]
    assert server.device_disable("phone") == {"kicked": 1}
    assert server.swan.terminated == ["4"]
    assert server.swan.loaded["devices"] == {}
    with open(server.l2tp.secrets) as fh:
        assert fh.read() == ""
    server.device_enable("phone")
    assert "phone" in server.swan.loaded["devices"]


def test_new_password(server):
    old = server.device_add("phone")["password"]
    server.device_password("phone")
    assert server.device_get("phone")["password"] not in (old, "")
    server.device_password("phone", "my-own-password")
    assert server.device_get("phone")["password"] == "my-own-password"
    refused("not_found", server.device_password, "nobody")


# ------------------------------------------------------------------ sessions
def test_l2tp_and_its_ipsec_are_one_session(server):
    server.device_add("router")
    ppp = session("ppp0", "l2tp", "router", remote="198.51.100.7")
    server.l2tp.sessions = lambda: [dict(ppp, pid=1)]
    server.l2tp.hang_up = lambda s: None
    server.swan.connected = [session("7", "l2tp", "", remote="198.51.100.7"), session("8", "l2tp", "", remote="198.51.100.8")]
    kinds = {s["id"]: s["kind"] for s in server.state()["sessions"]}
    assert kinds == {"ppp0": "l2tp", "8": "l2tp-pending"}
    server.session_kick("ppp0", "l2tp")
    assert server.swan.terminated == ["7"]
    refused("session_gone", server.session_kick, "99", "ikev2")


def test_traffic_counts_differences(server):
    server.swan.connected = [session("1", "ikev2", "a", rx=1000, tx=10)]
    server._sample()
    server.swan.connected = [session("1", "ikev2", "a", rx=1500, tx=30)]
    server._sample()
    server.swan.connected = [session("1", "ikev2", "a", rx=200, tx=5)]           # rekeyed: counters start over
    server._sample()
    assert server.traffic[-1][1:] == [1700, 35]
    assert server.device_list() == [] and server.last_seen["a"]["remote"] == "198.51.100.1"


# ------------------------------------------------------------------ settings
def test_full_and_split_tunnel(server):
    assert server.info()["mode"] == "full" and server.info()["routes"] == ["0.0.0.0/0"]       # like most VPN servers
    assert server.info()["push_dns"] == ["1.1.1.1", "9.9.9.9"]
    assert server.settings_update(mode="split") == {"changed": ["mode"], "kicked": 0}
    assert server.swan.loaded["mode"] == "split" and server.info()["routes"] == ["10.86.0.0/16"]
    assert server.info()["push_dns"] == []
    server.settings_update(dns="192.168.1.1")
    assert server.info()["push_dns"] == ["192.168.1.1"]
    refused("bad_mode", server.settings_update, mode="")


def test_a_device_with_its_own_choice(server):
    seen = {}
    server.firewall.apply = lambda plan, **settings: seen.update(settings)
    server.device_add("phone")
    server.device_add("office-pc", mode="split")
    assert server.device_get("office-pc")["info"]["routes"] == ["10.86.0.0/16"] and server.device_get("office-pc")["info"]["push_dns"] == []
    assert server.device_get("phone")["info"]["mode"] == "full"
    assert server.swan.loaded["devices"]["office-pc"]["mode"] == "split"
    assert seen["mode"] == "full" and seen["own"] == {"10.86.1.11": "split", "10.86.2.11": "split"}
    server.settings_update(mode="split")                                    # now the PC is like everybody else
    assert seen["own"] == {}
    assert server.device_update("phone", mode="full") == {"kicked": 0, "moved": False, "switched": True}
    assert seen["own"] == {"10.86.1.10": "full", "10.86.2.10": "full"} and server.device_list()[1]["own_mode"] == "full"
    assert not server.device_update("office-pc", mode="")["switched"]       # it stays where it is
    refused("bad_mode", server.device_update, "phone", mode="half")


def test_first_mode_from_the_environment(tmp_path):
    from fakes import make_engine
    assert make_engine(tmp_path, {"VPN_MODE": "split"}).info()["mode"] == "split"
    assert make_engine(tmp_path, {"VPN_MODE": "full"}).info()["mode"] == "split"        # only at the very first start
    with pytest.raises(SystemExit, match="full or split"):
        make_engine(tmp_path, {"VPN_MODE": "both"})


def test_what_devices_notice(server):
    assert server.settings_update(networks="192.168.1.0/24")["changed"] == ["routes"]
    assert server.settings_update(networks="192.168.1.0/24", dns="1.1.1.1", isolate=True)["changed"] == []
    assert server.settings_update(vpn_name="Acme VPN")["changed"] == ["address"]
    assert server.settings_update(mode="split", networks="")["changed"] == ["mode", "routes"]


def test_nobody_is_left_without_internet(server):
    """Devices send everything through the VPN until they connect again, even if it is no longer forwarded."""
    for name in ("phone", "pc", "tablet", "old", "router"):
        server.device_add(name)
    server.device_update("tablet", mode="full")
    server.swan.connected = [session(name, "ikev2", name, everything=True) for name in ("phone", "pc", "tablet")]
    server.swan.connected.append(session("old", "ikev2", "old"))                    # connected when it was a split tunnel
    server.l2tp.sessions = lambda: [dict(session("ppp0", "l2tp", "router"), pid=1)]
    assert server.device_update("pc", note="new")["kicked"] == 0
    assert server.device_update("pc", mode="split")["kicked"] == 1 and server.swan.terminated == ["pc"]
    assert server.settings_update(mode="split")["kicked"] == 1 and server.swan.terminated == ["pc", "phone"]
    assert server.settings_update(mode="full")["kicked"] == 0                       # the others lose nothing


def test_the_next_owner_of_an_address(server):
    """gets nothing of what the firewall knew about the last one."""
    seen = {}
    server.firewall.apply = lambda plan, **settings: seen.update(settings)
    server.settings_update(mode="split")
    server.device_add("alice", mode="full")
    assert seen["own"] == {"10.86.1.10": "full", "10.86.2.10": "full"}
    server.device_delete("alice")
    assert server.device_add("bob")["ikev2_address"] == "10.86.1.10" and seen["own"] == {}


def test_a_disabled_site(server):
    seen = {}
    server.firewall.apply = lambda plan, **settings: seen.update(settings)
    server.device_add("depot", kind="site", lan="192.168.50.0/24")
    assert (seen["sites"], seen["locked"]) == (["192.168.50.0/24"], [])
    server.device_disable("depot")
    assert (seen["sites"], seen["locked"]) == ([], ["192.168.50.0/24"])


def test_the_machine_itself_as_a_network(server):
    server.settings_update(mode="split", networks="10.86.0.1/32 192.168.1.0/24")
    assert server.info()["networks"] == ["10.86.0.1/32", "192.168.1.0/24"]
    assert server.info()["routes"] == ["10.86.0.0/16", "192.168.1.0/24"]            # it is in the first one
    assert server.device_add("depot", kind="site", lan="192.168.50.0/24")["reach"] == ["10.86.0.0/16", "192.168.1.0/24"]
    for net in ("10.86.0.0/16", "10.86.0.0/23", "10.86.1.5/32"):
        refused("overlap", server.settings_update, networks=net)


def test_name_servers_over_l2tp(server):
    """The shared options file cannot tell one device from another."""
    server.settings_update(dns="192.168.1.1 192.168.1.2 192.168.1.3")
    server.device_add("shop", password="secret-one")
    server.settings_update(dns="")
    server.device_add("depot", password="secret-two", mode="split")
    with open(server.l2tp.secrets) as fh:
        assert fh.read() == ('"shop" * "secret-one" 10.86.2.10 -- ms-dns 1.1.1.1 ms-dns 9.9.9.9\n'
                             '"depot" * "secret-two" 10.86.2.11 --\n')
    server.settings_update(dns="192.168.1.1 192.168.1.2 192.168.1.3")
    with open(server.l2tp.secrets) as fh:
        assert fh.read().count("-- ms-dns 192.168.1.1 ms-dns 192.168.1.2\n") == 2


def test_changes_are_complete_even_without_strongswan(server):
    server.device_add("router")
    ppp, hung_up = session("ppp0", "l2tp", "router"), []
    server.l2tp.sessions = lambda: [dict(ppp, pid=1)]
    server.l2tp.hang_up = hung_up.append

    def down(**configuration):
        raise ConnectionRefusedError
    server.swan.sync = server.swan.sessions = down
    refused("strongswan_down", server.device_disable, "router")
    assert server.device_list()[0]["disabled"] and len(hung_up) == 1
    refused("strongswan_down", server.settings_update, l2tp=False)
    assert not server.processes["xl2tpd"].running


def test_healthy_means_that_the_panel_can_be_opened(server):
    assert server.health() == "ok"
    server.panel_answers = lambda: False
    assert "panel" in refused("not_running", server.health).params["names"]
    server.panel_answers = lambda: True
    server.processes["nginx"].running = False
    assert refused("not_running", server.health).params == {"names": "nginx"}


def test_unavailable_l2tp(server):
    server.ppp_problem = "the kernel module l2tp_ppp is missing"
    server.switch_l2tp()
    service = next(s for s in server.state()["services"] if s["name"] == "xl2tpd")
    assert service["state"] == "unavailable" and "l2tp_ppp" in service["detail"]
    assert server.info()["l2tp"]["enabled"] and not server.info()["l2tp"]["works"]


def test_a_new_prefix_that_swallows_a_network(tmp_path):
    from fakes import make_engine
    make_engine(tmp_path, {"VPN_HOST": "vpn.example.com"}).settings_update(networks="10.99.5.0/24")
    engine = make_engine(tmp_path, {"VPN_PREFIX": "10.99"})
    assert any("10.99.5.0/24 cannot be reached" in text for _, _, text in engine.log.tail(50))
    with pytest.raises(SystemExit, match="private"):
        make_engine(tmp_path, {"VPN_PREFIX": "100.64"})


def test_l2tp_switch(server):
    server.settings_update(l2tp=False)
    assert server.swan.loaded["l2tp"] is None and not server.processes["xl2tpd"].running
    refused("l2tp_off", server.service_restart, "xl2tpd")
    old = server.l2tp_key()
    server.settings_update(l2tp=True)
    assert server.l2tp_key(rotate=True) != old


def test_host_from_the_environment_wins(tmp_path):
    from fakes import make_engine
    engine = make_engine(tmp_path, {"VPN_HOST": "vpn.example.com", "VPN_PREFIX": "10.99"})
    assert engine.info()["host"] == "vpn.example.com" and engine.info()["nets"]["vpn"] == "10.99.0.0/16"
    refused("host_locked", engine.settings_update, host="other.example.com")
    with pytest.raises(SystemExit):
        make_engine(tmp_path, {"VPN_HOST": "https://nonsense"})


def test_settings_are_checked(server):
    refused("bad_host", server.settings_update, host="localhost")
    refused("bad_mode", server.settings_update, mode="half")
    refused("bad_vpn_name", server.settings_update, vpn_name="it's")
    refused("too_many_dns", server.settings_update, dns="1.1.1.1 2.2.2.2 3.3.3.3 4.4.4.4")
    refused("unknown_setting", server.settings_update, colour="red")


# ------------------------------------------------------------------ files
def test_secrets_are_private(server):
    server.device_add("laptop")
    for path in (server.store.path, server.pki.ca_key, server.pki.path("server.key"), server.l2tp.secrets):
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600, path


def test_certificates(server):
    from ipsecui.agent.pki import openssl
    text = openssl("x509", "-in", server.pki.path("server.crt"), "-noout", "-text")
    assert "DNS:vpn.example.com" in text and "TLS Web Server Authentication" in text and "1.3.6.1.5.5.8.2.2" in text.replace("ipsec Internet Key Exchange", "1.3.6.1.5.5.8.2.2")
    first = server.pki.read("server.crt")
    server.settings_update(vpn_name="Acme VPN")
    assert server.pki.read("server.crt") == first                    # nothing about it changed
    server.settings_update(host="203.0.113.10")
    assert "IP Address:203.0.113.10" in openssl("x509", "-in", server.pki.path("server.crt"), "-noout", "-ext", "subjectAltName")
    openssl("verify", "-CAfile", server.pki.ca_crt, server.pki.path("server.crt"), server.pki.path("panel.crt"))


def test_half_a_backup(server):
    """A certificate without its key is of no use."""
    first = server.pki.read("server.crt")
    server.pki.ensure_leaf("other", ["vpn.example.com"])
    os.replace(server.pki.path("other.key"), server.pki.path("server.key"))
    assert server.pki.ensure_leaf("server", ["vpn.example.com"]) and server.pki.read("server.crt") != first
    assert not server.pki.ensure_leaf("server", ["vpn.example.com"])


def test_leases_survive_a_second_login(tmp_path):
    """strongSwan marks an address as taken; the next login must get it all the same."""
    leases = Leases(str(tmp_path / "leases"), Plan())
    leases.create()
    leases.sync({"laptop": (10, "full"), "bob@home": (11, "split")}, {"full": ["1.1.1.1"], "split": []})
    db = sqlite3.connect(leases.path)
    taken = "UPDATE addresses SET acquired = 5, released = 0 WHERE released != 0 AND identity = (SELECT id FROM identities WHERE data = ?)"
    for _ in range(2):
        assert db.execute(taken, (b"laptop",)).rowcount == 1
    assert db.execute("SELECT type FROM identities WHERE data = ?", (b"bob@home",)).fetchone() == (3,)
    db.commit()
    leases.sync({"bob@home": (11, "split")}, {})
    query = "SELECT p.name, a.address FROM addresses a JOIN pools p ON p.id = a.pool"
    assert db.execute(query).fetchall() == [("split", bytes([10, 86, 1, 11]))]


def test_name_servers(tmp_path):
    leases = Leases(str(tmp_path / "leases"), Plan())
    leases.create()

    def handed_out(**dns):
        leases.sync({}, dns)
        with sqlite3.connect(leases.path) as db:
            return db.execute("SELECT p.name, a.type, a.value FROM attributes a JOIN attribute_pools p ON p.id = a.pool ORDER BY a.id").fetchall()
    assert handed_out(full=["1.1.1.1"], split=[]) == [("full", 3, b"\x01\x01\x01\x01")]
    # the empty domain is for Apple devices: without it, they only use the servers with a full tunnel
    assert handed_out(full=[], split=["1.1.1.1"]) == [("split", 3, b"\x01\x01\x01\x01"), ("split", 25, b"")]


def test_leases_ignore_case(tmp_path):
    """strongSwan lets "LapTop" in as "laptop" and then asks for the address of "LapTop"."""
    leases = Leases(str(tmp_path / "leases"), Plan())
    leases.create()
    leases.sync({"laptop": (10, "full"), "laptop2": (11, "full"), "bob@home": (12, "split")}, {})
    db = sqlite3.connect(leases.path)

    def address(kind, name):
        identity = db.execute("INSERT INTO identities (type, data) VALUES (?, ?)", (kind, name)).lastrowid
        found = db.execute("SELECT address FROM addresses WHERE identity = ?", (identity,)).fetchall()
        db.commit()
        return [tuple(a) for a, in found]
    assert address(2, b"LapTop") == [(10, 86, 1, 10)]
    assert address(3, b"Bob@HOME") == [(10, 86, 1, 12)]
    assert address(2, b"stranger") == []
    leases.sync({"laptop": (13, "split")}, {})                                  # also after a change
    assert address(2, b"LapTop") == [(10, 86, 1, 13)]


def test_sessions_know_the_real_name(server):
    server.device_add("laptop")
    server.swan.connected = [session("1", "ikev2", "LapTop"), session("2", "ikev2", "stranger")]
    assert {s["device"] for s in server.state()["sessions"]} == {"laptop", "stranger"}
    server.device_disable("laptop")
    assert server.swan.terminated == ["1"]


def test_a_damaged_configuration_is_reported(tmp_path):
    from fakes import make_engine
    make_engine(tmp_path)
    (tmp_path / "data" / "config.json").write_text("{ oops")
    with pytest.raises(SystemExit, match="damaged"):
        make_engine(tmp_path)

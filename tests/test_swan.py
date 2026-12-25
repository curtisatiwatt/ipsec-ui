"""What strongSwan is told, and in which order."""
import pytest

from ipsecui.agent import swan


class FakeVici:
    """Keeps connections in the order they were loaded, as strongSwan does."""
    conns, log = {}, []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def request(self, command, message=None):
        return {"get-conns": {"conns": list(self.conns)}}.get(command, {})

    def do(self, command, message):
        self.log.append((command, next(iter(message.values())) if command == "unload-conn" else next(iter(message))))
        if command == "load-conn":
            self.conns.update(message)
        elif command == "unload-conn":
            del self.conns[message["name"]]
        return {"id": "key"}


@pytest.fixture
def sync(monkeypatch):
    monkeypatch.setattr(swan, "Vici", FakeVici)
    monkeypatch.setattr(FakeVici, "conns", {})
    monkeypatch.setattr(FakeVici, "log", [])
    instance = swan.Swan()

    def _sync(mode="full", **devices):
        FakeVici.log.clear()
        instance.sync(host="vpn.example.com", certificate="crt", key="key", ca="ca", mode=mode, sites={}, l2tp=None,
                      routes={"full": ["0.0.0.0/0"], "split": ["10.86.0.0/16"]},
                      devices={name: {"password": "secret", "mode": choice} for name, choice in devices.items()})
        return list(FakeVici.conns)
    return _sync


def test_the_connections_for_everybody_are_always_the_last(sync):
    assert sync(phone="full", pc="full") == ["windows", "ikev2"]
    assert sync(phone="full", pc="split") == ["windows-pc", "ikev2-pc", "windows", "ikev2"]
    own = FakeVici.conns["ikev2-pc"]
    assert own["remote"]["eap_id"] == "pc" and own["children"]["ikev2"]["local_ts"] == ["10.86.0.0/16"] and own["pools"] == ["split"]
    assert FakeVici.conns["ikev2"]["remote"]["eap_id"] == "%any" and FakeVici.conns["ikev2"]["pools"] == ["full"]
    assert sync(phone="split", pc="split")[-2:] == ["windows", "ikev2"]
    assert sync(mode="split", phone="split", pc="split") == ["windows", "ikev2"]
    assert FakeVici.conns["ikev2"]["children"]["ikev2"]["local_ts"] == ["10.86.0.0/16"]


def test_nothing_is_loaded_twice(sync):
    sync(phone="full", pc="split")
    sync(phone="full", pc="split")
    assert not [entry for entry in FakeVici.log if entry[0] in ("load-conn", "unload-conn")]


def test_windows_may_ask_for_its_routes(sync):
    """It introduces itself with an IP address. Phones do not get the broadcast address: what they
    send there is meant for the network they are in."""
    sync(mode="split", pc="full")
    subnets = {name: conn["children"]["ikev2"]["local_ts"] for name, conn in FakeVici.conns.items()}
    assert subnets == {"windows-pc": ["0.0.0.0/0"], "ikev2-pc": ["0.0.0.0/0"],
                       "windows": ["10.86.0.0/16", "255.255.255.255/32"], "ikev2": ["10.86.0.0/16"]}
    assert FakeVici.conns["windows-pc"]["remote"] == {"auth": "eap-mschapv2", "eap_id": "pc", "id": "0.0.0.0/0"}
    assert "id" not in FakeVici.conns["ikev2-pc"]["remote"]

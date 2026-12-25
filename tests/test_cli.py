"""The command line, with the real engine behind it."""
import re

import pytest

from ipsecui import cli

from fakes import DirectAgent


@pytest.fixture
def vpn(server, capsys):
    def _vpn(*words):
        cli.run(cli.build_parser().parse_args(words), DirectAgent(server).call)
        return capsys.readouterr().out
    return _vpn


def test_devices(vpn):
    assert re.search(r"Password +\S{20}\n", vpn("add", "laptop"))
    vpn("add", "depot", "--site", "192.168.50.0/24")
    assert re.search(r"^laptop +device +active +10\.86\.1\.10 +never$", vpn("list"), re.M)
    assert vpn("disable", "laptop") == "laptop: disabled\n"


def test_who_is_disconnected_by_another_mode(vpn, server):
    vpn("add", "laptop")
    assert "closed" not in vpn("mode")
    server.swan.connected = [{"id": "1", "kind": "ikev2", "device": "laptop", "address": "", "remote": "", "seconds": 1, "cipher": "", "rx": 0, "tx": 0, "everything": True}]
    assert "1 connection(s) closed" in vpn("mode", "split")
    assert "laptop sends through the VPN: everything" in vpn("mode", "full", "laptop")
    assert "except laptop" in vpn("mode")


def test_panel_password(tmp_path, monkeypatch, capsys):
    from ipsecui.web import accounts
    monkeypatch.setattr(accounts, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    known = accounts.Accounts(str(tmp_path))
    known.update("..", password="a long enough password", create=True)              # 1.1.0 let this one in

    def set_password(login, password="another long password"):
        cli.panel_password(cli.build_parser().parse_args(["panel-password", login, "--password", password]))
    for login in ("a/b", "", "../x"):
        with pytest.raises(SystemExit, match="Login names"):
            set_password(login)
    with pytest.raises(SystemExit, match="Too short"):
        set_password("alex", "short")
    set_password("alex")
    set_password("..")
    assert set(known.admins()) == {"alex", ".."} and known.verify("alex", "another long password")

import os
import socket
import threading

import pytest

from ipsecui.rpc import ApiError, Client, Server


def commands():
    def refuse():
        raise ApiError("not_found", name="x")

    def crash():
        raise RuntimeError("oops")
    return {"echo": lambda **kw: kw, "refuse": refuse, "crash": crash}


@pytest.fixture
def path(tmp_path):
    path = str(tmp_path / "agent.sock")
    server = Server(path, commands(), uids={os.getuid()}, gid=os.getgid())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield path
    server.shutdown()


def test_calls(path, capsys):
    client = Client(path)
    assert client.call("echo", name="ü", n=1) == {"name": "ü", "n": 1}
    for cmd, code in (("refuse", "not_found"), ("crash", "internal"), ("nonsense", "unknown_command")):
        with pytest.raises(ApiError) as info:
            client.call(cmd)
        assert info.value.code == code
    assert "oops" in capsys.readouterr().err


def test_strangers_get_no_answer(tmp_path):
    path = str(tmp_path / "agent.sock")
    server = Server(path, commands(), uids={os.getuid() + 1}, gid=os.getgid())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with pytest.raises(ApiError) as info:
        Client(path).call("echo")
    assert info.value.code == "agent_down"
    server.shutdown()


def test_garbage(path):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect(path)
        sock.sendall(b"not json\n")
        assert b"internal" in sock.recv(1000)


def test_no_agent(tmp_path):
    with pytest.raises(ApiError) as info:
        Client(str(tmp_path / "nothing")).call("state")
    assert info.value.code == "agent_down"

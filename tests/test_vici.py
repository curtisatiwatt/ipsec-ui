import pytest

from ipsecui.agent.vici import ViciError, decode, encode


def test_round_trip():
    message = {"version": "2", "pools": ["a", "b"], "empty": [], "local": {"id": "x", "deeper": {"certs": ["PEM"]}}, "last": "value"}
    assert decode(encode(message)) == message


def test_values():
    assert decode(encode({"yes": True, "no": False, "number": 7, "raw": b"\x41", "left out": None})) == \
        {"yes": "yes", "no": "no", "number": "7", "raw": "A"}


def test_long_values_and_garbage():
    assert decode(encode({"key": "x" * 5000}))["key"] == "x" * 5000
    with pytest.raises(ViciError):
        decode(b"\x63")

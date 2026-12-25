import pytest

from ipsecui import names


@pytest.mark.parametrize("name", ["laptop", "Alice.iPhone_2", "bob@home", "7", "7-8", "10.0.0.1-pc", "a" * 63])
def test_good_device_names(name):
    assert names.valid_device(name)


@pytest.mark.parametrize("name", ["", "-x", ".hidden", "@home", "two words", "a/b", "ü", "a" * 64, "10.0.0.1", "10.0.0.1-10.0.0.9", "0.0.0.0-255.255.255.255", 'x"y', "x\n", None])
def test_bad_device_names(name):
    assert not names.valid_device(name)


def test_logins():
    assert all(names.valid_login(login) for login in ("al", "Alex.B-1", "alex@example.com", "a" * 32))
    assert not any(names.valid_login(login) for login in ("a", "..", ".a", "-a", "_a", "a/b", "a" * 33, "", None))


@pytest.mark.parametrize("host", ["vpn.example.com", "203.0.113.10", "a-b.example", "xn--bcher-kva.example"])
def test_good_hosts(host):
    assert names.valid_host(host)


@pytest.mark.parametrize("host", ["", "localhost", "https://vpn.example.com", "vpn.example.com:500", "1.2.3", "300.1.1.1", "-a.example",
                                  "2001:db8::1", "vpn..com", "a b.com", "x" * 60 + ".com.example"])
def test_bad_hosts(host):
    assert not names.valid_host(host)


def test_networks():
    assert [str(n) for n in names.parse_networks("192.168.1.7/24, 10.1.0.0/16\n192.168.1.0/24")] == ["192.168.1.0/24", "10.1.0.0/16"]
    assert names.parse_networks("  ") == []
    for bad in ("0.0.0.0/0", "192.168.1.0/33", "home", "2001:db8::/32"):
        with pytest.raises(ValueError):
            names.parse_networks(bad)

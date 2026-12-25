"""What names, passwords, subnets and switches may look like. Shared by the agent, the panel and the CLI."""
import ipaddress
import re

# Also used as HTML `pattern` attributes, hence the escaped hyphens.
DEVICE_PATTERN = r"[A-Za-z0-9][A-Za-z0-9._@\-]{0,62}"
PASSWORD_PATTERN = r"[A-Za-z0-9._~+=@%!*,:\-]{8,128}"
LOGIN_PATTERN = r"[A-Za-z0-9][A-Za-z0-9._@\-]{1,31}"
VPN_NAME_PATTERN = r"[A-Za-z0-9][A-Za-z0-9 ._\-]{0,30}[A-Za-z0-9]"

_HOST_LABEL = re.compile(r"(?!-)[A-Za-z0-9_-]{1,63}(?<!-)")


def switched_on(text):
    """A yes or no from the environment"""
    return (text or "").strip().lower() in ("1", "true", "yes", "on")


def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def valid_device(name):
    """A device name is also its VPN user name and its IKE identity. strongSwan would read
    something that looks like an IP address, or like a range of them, as that, so those are refused."""
    return bool(re.fullmatch(DEVICE_PATTERN, name or "")) and not all(is_ip(part) for part in name.split("-"))


def valid_password(password):
    """Characters that survive every config file and client dialog the password ends up in."""
    return bool(re.fullmatch(PASSWORD_PATTERN, password or ""))


def valid_login(login):
    return bool(re.fullmatch(LOGIN_PATTERN, login or ""))


def valid_vpn_name(name):
    return bool(re.fullmatch(VPN_NAME_PATTERN, name or ""))


def valid_host(host):
    """A DNS name or an IPv4 address, as clients dial it. 64 characters is the most a
    certificate's common name can hold."""
    if not host or len(host) > 64:
        return False
    if is_ip(host):
        return ipaddress.ip_address(host).version == 4
    labels = host.split(".")
    if len(labels) < 2 or labels[-1].isdigit():
        return False
    return all(_HOST_LABEL.fullmatch(label) for label in labels)


def parse_networks(text):
    """IPv4 subnets separated by spaces, commas or line breaks -> list of IPv4Network.
    Raises ValueError (with the offending item as its argument) on anything else."""
    nets = []
    for item in re.split(r"[\s,;]+", (text or "").strip()):
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError(item) from None
        if net.version != 4 or net.prefixlen < 8:
            raise ValueError(item)
        if net not in nets:
            nets.append(net)
    return nets


def parse_addresses(text):
    """IPv4 addresses separated by spaces, commas or line breaks -> list of str."""
    result = []
    for item in re.split(r"[\s,;]+", (text or "").strip()):
        if not item:
            continue
        if not is_ip(item) or ipaddress.ip_address(item).version != 4:
            raise ValueError(item)
        if item not in result:
            result.append(item)
    return result

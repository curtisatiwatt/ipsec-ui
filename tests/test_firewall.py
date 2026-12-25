import ipaddress
import subprocess

import pytest

from ipsecui.agent.firewall import Firewall, rules, script
from ipsecui.agent.plan import Plan

from fakes import QuietLog


PLAIN = {"mode": "split", "own": {}, "networks": [], "sites": [], "locked": [], "isolate": False}


def filter_rules(**settings):
    return rules(Plan(), **{**PLAIN, **settings})["filter"]


def position(lines, *words):
    return next(i for i, line in enumerate(lines) if all(w in line for w in words))


def test_split_tunnel_forwards_nothing_to_the_internet():
    lines = filter_rules()
    assert not any(line.startswith("-A VPN-CLIENT -s 10.86.1.0/24 -j ACCEPT") for line in lines)
    assert [l for l in lines if "VPN-CLIENT" in l][-1] == "-A VPN-CLIENT -j REJECT --reject-with icmp-net-prohibited"


def test_full_tunnel_is_for_devices_only():
    lines = filter_rules(mode="full", sites=["192.168.50.0/24"])
    assert "-A VPN-CLIENT -s 10.86.1.0/24 -j ACCEPT" in lines
    assert not any("-s 192.168.50.0/24 -j ACCEPT" in l and "VPN-CLIENT" in l for l in lines)


def test_devices_with_their_own_choice():
    lines = filter_rules(mode="split", own={"10.86.1.12": "full"})
    assert "-A VPN-CLIENT -s 10.86.1.12/32 -j ACCEPT" in lines
    lines = filter_rules(mode="full", own={"10.86.1.12": "split"}, networks=["192.168.1.0/24"])
    refused = position(lines, "-s 10.86.1.12/32", "REJECT")
    assert position(lines, "-d 192.168.1.0/24", "ACCEPT") < refused < position(lines, "-s 10.86.1.0/24 -j ACCEPT")


def test_offline_devices_and_sites_are_never_reached_unencrypted():
    """The refusal comes before anything is accepted, open connections included."""
    lines = filter_rules(mode="full", sites=["192.168.50.0/24"], networks=["192.168.1.0/24"])
    first_accept = position(lines, "-A VPN-FORWARD", "ESTABLISHED", "ACCEPT")
    for net, wrong_way in (("10.86.1.0/24", "--pol none"), ("192.168.50.0/24", "--pol none"), ("10.86.2.0/24", "! -o ppp+")):
        assert position(lines, "-A VPN-FORWARD -d " + net, wrong_way, "REJECT") < first_accept
        assert position(lines, "-A VPN-OUT -d " + net, wrong_way, "DROP")
    assert position(lines, "-d 10.86.0.0/16", "REJECT") < position(lines, "-A VPN-CLIENT -s 10.86.1.0/24 -j ACCEPT")


def test_the_network_of_a_disabled_site_is_out_of_reach():
    lines = filter_rules(mode="full", locked=["192.168.50.0/24"])
    first_accept = position(lines, "-A VPN-FORWARD", "ESTABLISHED", "ACCEPT")
    assert position(lines, "-A VPN-FORWARD -d 192.168.50.0/24", "--pol none", "REJECT") < first_accept
    assert position(lines, "-A VPN-OUT -d 192.168.50.0/24", "--pol none", "DROP")
    assert not [l for l in lines if "192.168.50.0" in l and ("ACCEPT" in l or "-j VPN-CLIENT" in l)]


@pytest.mark.parametrize("mode", ["full", "split"])
def test_the_machine_is_out_of_reach_unless_the_settings_say_so(mode):
    """Docker's network with the machine under the container, and the clouds' addresses for credentials"""
    refused = [position(filter_rules(mode=mode), "-A VPN-CLIENT " + net, "REJECT")
               for net in ("-d 10.86.0.0/16", "-p tcp -d 169.254.0.0/16", "-p tcp -d 100.100.100.200/32")]
    assert max(refused) < len(filter_rules(mode=mode)) - 1 and "10.86.0.0/24" not in " ".join(filter_rules(mode=mode))
    lines = filter_rules(mode=mode, own={"10.86.1.12": "full"}, networks=["10.86.0.1/32", "169.254.169.254/32"])
    assert position(lines, "-d 10.86.0.1/32 -j ACCEPT") < position(lines, "-A VPN-CLIENT -d 10.86.0.0/16", "REJECT")
    assert position(lines, "-d 169.254.169.254/32 -j ACCEPT") < position(lines, "-d 169.254.0.0/16", "REJECT") < position(lines, "-s 10.86.1.12/32 -j ACCEPT")


def test_the_panel_has_one_address_in_the_vpn():
    """At the others, it may believe what a visitor says about their address."""
    lines = filter_rules()
    for arrival in ("--pol ipsec", "-i ppp+"):
        assert position(lines, "-A VPN-IN -p tcp --dport 9500", arrival, "! -d 10.86.1.1 -j REJECT")


def test_isolation_comes_first():
    lines = filter_rules(isolate=True)
    assert position(lines, "-s 10.86.1.0/24 -d 10.86.2.0/24", "REJECT") < position(lines, "VPN-CLIENT -d 10.86.1.0/24")


def test_l2tp_and_dhcp_only_inside_ipsec():
    lines = filter_rules()
    for port in ("--dport 1701", "--dport 67"):
        assert position(lines, "VPN-IN", port, "--pol ipsec", "ACCEPT") < position(lines, "VPN-IN", port, "DROP")
    assert position(lines, "VPN-OUT", "1701", "--pol none", "DROP")


class FakeIptables(Firewall):
    """`broken`: words that make a command fail."""

    def __init__(self, *broken):
        super().__init__(QuietLog())
        self.broken, self.ran = broken, []

    def _run(self, flavour, *args, stdin=None):
        text = " ".join([flavour, *args, stdin or ""])
        self.ran.append(text)
        failed = "-C" in args or any(all(word in text for word in broken.split("+")) for broken in self.broken)
        return subprocess.CompletedProcess(args, int(failed), "", "no %s here\nTry `iptables -h'" % flavour if failed else "")


@pytest.mark.parametrize("broken, flavour", [((), "nft"), (("nft",), "legacy"), (("TCPMSS",), "nft"), (("nft", "legacy+TCPMSS"), "legacy")])
def test_what_the_kernel_lacks(broken, flavour):
    firewall = FakeIptables(*broken)
    assert firewall.apply(Plan(), **PLAIN)
    assert firewall.flavour == flavour and not firewall.error
    assert any(t.startswith(flavour + " -t filter -I OUTPUT 1 -j VPN-OUT") for t in firewall.ran)


def test_no_firewall_at_all():
    firewall = FakeIptables("nft", "legacy")
    assert not firewall.apply(Plan(), **PLAIN)
    assert firewall.error == "iptables-nft: no nft here; iptables-legacy: no legacy here"


def test_script_declares_every_chain():
    text = script(rules(Plan(), **PLAIN))
    for chain in ("VPN-IN", "VPN-OUT", "VPN-FORWARD", "VPN-CLIENT", "VPN-NAT", "VPN-MSS"):
        assert ":%s - [0:0]" % chain in text
    assert text.count("COMMIT") == 3


def test_plan():
    plan = Plan("172.20")
    assert str(plan.net) == "172.20.0.0/16" and plan.gateway == "172.20.1.1"
    assert plan.ikev2_address(10) == "172.20.1.10" and plan.l2tp_address(10) == "172.20.2.10"
    assert ipaddress.ip_address(plan.gateway) in plan.ikev2
    for bad in ("8.8", "10", "10.86.0", "10.300", "172.15", ""):
        with pytest.raises(ValueError):
            Plan(bad)

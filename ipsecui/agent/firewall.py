"""iptables rules inside the container's own network namespace. The host's rules are not touched.

The rules live in chains of their own and are replaced in one go, so changing a setting never
leaves a moment without them.
"""
import subprocess

# table -> [(built-in chain, our chain)]
_HOOKS = {"filter": [("INPUT", "VPN-IN"), ("OUTPUT", "VPN-OUT"), ("FORWARD", "VPN-FORWARD")],
          "nat": [("POSTROUTING", "VPN-NAT")], "mangle": [("FORWARD", "VPN-MSS")]}
_FROM_IPSEC = "-m policy --dir in --pol ipsec"
_TO_IPSEC = "-m policy --dir out --pol ipsec"
_NOT_IPSEC = "-m policy --dir out --pol none"


def rules(plan, *, mode, own, networks, sites, isolate):
    """-> {table: [lines]}. `own`: {address: mode} of devices that differ from `mode`, `networks`:
    extra subnets behind the server, `sites`: LANs of site-to-site routers."""
    ikev2, l2tp = str(plan.ikev2), str(plan.l2tp)
    # (source, how it arrives)
    sources = [(ikev2, _FROM_IPSEC), (l2tp, "-i ppp+")] + [(lan, _FROM_IPSEC) for lan in sites]

    # L2TP is only spoken inside IPsec, and only devices may ask for their routes (see dhcp.py)
    incoming = []
    for port in (1701, 67):
        incoming += ["-A VPN-IN -p udp --dport %d %s -j ACCEPT" % (port, _FROM_IPSEC),
                     "-A VPN-IN -p udp --dport %d -j DROP" % port]
    outgoing = ["-A VPN-OUT -o lo -j RETURN",
                "-A VPN-OUT -p udp --sport 1701 %s -j DROP" % _NOT_IPSEC]

    # What is meant for a device or a site leaves through its tunnel or not at all. This comes first:
    # when one goes offline, what others keep sending to it would otherwise go out unencrypted.
    unreachable = "-j REJECT --reject-with icmp-host-unreachable"
    forward = []
    for target, wrong_way in [(ikev2, _NOT_IPSEC), (l2tp, "! -o ppp+")] + [(lan, _NOT_IPSEC) for lan in sites]:
        outgoing.append("-A VPN-OUT -d %s %s -j DROP" % (target, wrong_way))
        forward.append("-A VPN-FORWARD -d %s %s %s" % (target, wrong_way, unreachable))
    forward.append("-A VPN-FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
    for source, arrival in sources:
        forward.append("-A VPN-FORWARD -s %s %s -j VPN-CLIENT" % (source, arrival))
    forward.append("-A VPN-FORWARD -j DROP")

    # What a device or site may reach
    if isolate:
        for source in (ikev2, l2tp):
            for target in (ikev2, l2tp):
                forward.append("-A VPN-CLIENT -s %s -d %s -j REJECT" % (source, target))
    for target in [ikev2, l2tp, *sites, plan.docker]:
        forward.append("-A VPN-CLIENT -d %s -j ACCEPT" % target)
    forward.append("-A VPN-CLIENT -d %s %s" % (plan.net, unreachable))
    # Outside: the extra networks, and in full mode the internet for devices (not for whole LANs
    # behind site-to-site routers)
    for target in networks:
        forward.append("-A VPN-CLIENT -d %s -j ACCEPT" % target)
    prohibited = "-j REJECT --reject-with icmp-net-prohibited"
    for address, choice in own.items():
        forward.append("-A VPN-CLIENT -s %s/32 %s" % (address, "-j ACCEPT" if choice == "full" else prohibited))
    if mode == "full":
        for source in (ikev2, l2tp):
            forward.append("-A VPN-CLIENT -s %s -j ACCEPT" % source)
    forward.append("-A VPN-CLIENT " + prohibited)

    # Whatever leaves towards Docker's network carries this container's address
    nat = ["-A VPN-NAT -s %s ! -o ppp+ %s -j MASQUERADE" % (source, _NOT_IPSEC) for source, _ in sources]

    # Tunnels have a smaller MTU; without clamping, some websites hang
    mss = []
    for match, size in [("-s %s %s" % (ikev2, _FROM_IPSEC), 1360), ("-d %s %s" % (ikev2, _TO_IPSEC), 1360),
                        ("-i ppp+", 1240), ("-o ppp+", 1240)] + \
                       [("-s %s %s" % (lan, _FROM_IPSEC), 1360) for lan in sites] + \
                       [("-d %s %s" % (lan, _TO_IPSEC), 1360) for lan in sites]:
        mss.append("-A VPN-MSS -p tcp --tcp-flags SYN,RST SYN %s -m tcpmss --mss %d:65535 -j TCPMSS --set-mss %d"
                   % (match, size + 1, size))
    return {"filter": incoming + outgoing + forward, "nat": nat, "mangle": mss}


def script(tables):
    """Input for iptables-restore --noflush: declaring a chain empties it, the commit is atomic."""
    out = []
    for table, lines in tables.items():
        chains = [ours for _builtin, ours in _HOOKS[table]] + (["VPN-CLIENT"] if table == "filter" else [])
        out += ["*" + table, *(":%s - [0:0]" % chain for chain in chains), *lines, "COMMIT"]
    return "\n".join(out) + "\n"


class Firewall:
    def __init__(self, log):
        self.log = log
        self.flavour = None         # "nft" or "legacy", whichever the kernel supports
        self.error = ""

    def _run(self, flavour, *args, stdin=None):
        tool = "iptables-%s" % flavour
        if args and args[0] == "restore":
            argv = [tool + "-restore", "-w", "10", *args[1:]]
        else:
            argv = [tool, "-w", "10", *args]
        return subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=30)

    def apply(self, plan, **settings):
        tables = rules(plan, **settings)
        # nice to have, and the first to be missing from a small kernel
        optional = {"mangle": tables.pop("mangle")}
        problems = []
        for flavour in [self.flavour] if self.flavour else ["nft", "legacy"]:
            problem = self._load(flavour, tables)
            if not problem:
                first, self.flavour, self.error = self.flavour is None, flavour, ""
                problem = self._load(flavour, optional)
                if first:
                    self.log.write("agent", "firewall rules loaded (iptables-%s)%s" % (
                        flavour, problem and ", except for the packet size: " + problem))
                return True
            problems.append("iptables-%s: %s" % (flavour, problem))
        self.error = "; ".join(problems)
        self.log.write("agent", "firewall rules could not be loaded: " + self.error)
        return False

    def _load(self, flavour, tables):
        """-> what went wrong, or "" """
        steps = [(("restore", "--noflush"), script(tables))]
        for table in tables:
            for builtin, ours in _HOOKS[table]:
                if self._run(flavour, "-t", table, "-C", builtin, "-j", ours).returncode != 0:
                    steps.append((("-t", table, "-I", builtin, "1", "-j", ours), None))
        for args, stdin in steps:
            res = self._run(flavour, *args, stdin=stdin)
            if res.returncode != 0:
                return (res.stderr.strip().splitlines() or ["exit code %d" % res.returncode])[0]
        return ""

"""Sentences for the agent's error codes."""
from .i18n import _


def explain(error):
    """ApiError -> text in the visitor's language."""
    texts = {
        "agent_down": _("The VPN service is not answering. Is the container still starting?"),
        "timeout": _("The VPN service took too long to answer."),
        "strongswan_down": _("Saved, but strongSwan is not answering right now. "
                             "The change takes effect as soon as it is back."),
        "exists": _("A device named %(name)s already exists."),
        "not_found": _("There is no device named %(name)s."),
        "bad_name": _("Names are 1-63 letters, digits and . _ @ - and start with a letter or digit. "
                      "They must not look like an IP address."),
        "bad_site_name": _("The name of a site-to-site router cannot contain an @."),
        "bad_password": _("Passwords are 8-128 characters: letters, digits and . _ ~ + = @ %% ! * , : -"),
        "bad_network": _("%(value)s is not an IPv4 subnet. Write it like 192.168.50.0/24."),
        "bad_address": _("%(value)s is not an IPv4 address."),
        "bad_host": _("That is not a domain name or public IPv4 address, such as vpn.example.com or 203.0.113.10."),
        "bad_vpn_name": _("The name is 2-32 letters, digits, spaces and . _ -"),
        "host_locked": _("The server address is set by VPN_HOST in the container's environment. Change it there."),
        "lan_missing": _("Enter the subnet behind this router, for example 192.168.50.0/24."),
        "overlap": _("%(value)s overlaps with %(other)s. Every network needs its own address range."),
        "full": _("All %(size)s device addresses are in use. Delete devices that are no longer needed."),
        "too_many_dns": _("Three DNS servers at most."),
        "session_gone": _("That connection is already gone."),
        "l2tp_off": _("L2TP is switched off."),
    }
    text = texts.get(error.code)
    if text is None:
        return _("Something went wrong: %(error)s", error=str(error)[:300])
    return text % error.params if error.params else text.replace("%%", "%")

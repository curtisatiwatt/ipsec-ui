"""Small things every page needs."""
import ipaddress
import os
import re
import shutil
import subprocess

from flask import Response, abort, current_app, flash, g, request
from markupsafe import Markup

from .. import names
from .i18n import _, ngettext


def call(cmd, **args):
    """Ask the agent. An ApiError ends up as a message to the user, see app.on_api_error()."""
    return current_app.agent.call(cmd, **args)


def refuse(text):
    g.error_text = text
    abort(403)


def download(data, filename, mimetype):
    resp = Response(data, mimetype=mimetype)
    resp.headers["Content-Disposition"] = 'attachment; filename="%s"' % filename
    return resp


def qr_code(text):
    """Inline SVG, drawn by qrencode. Empty where that is not installed (development)."""
    if not shutil.which("qrencode"):
        return ""
    res = subprocess.run(["qrencode", "-t", "SVG", "--svg-path", "--rle", "-m", "2", "-l", "M", "-o", "-"],
                         input=text, capture_output=True, text=True, timeout=10, check=True)
    return Markup(res.stdout[res.stdout.index("<svg"):])


def visited_host():
    """The address in the visitor's browser, without the port."""
    return re.sub(r":\d+$", "", request.host).lower()


def is_private(host):
    return host == "localhost" or (names.is_ip(host) and ipaddress.ip_address(host).is_private)


def mode_name(mode):
    """What goes through the VPN, in a word or two."""
    return {"full": _("Everything"), "split": _("Only the VPN itself")}[mode]


def tell_about_kicked(count):
    """These devices sent everything through the VPN, and may no longer."""
    if count:
        flash(ngettext("%(num)s device was disconnected, because its internet access would have stopped. "
                       "It follows when it reconnects.",
                       "%(num)s devices were disconnected, because their internet access would have stopped. "
                       "They follow when they reconnect.", count), "warn")


def tell_about_routes(mode=False, networks=True, but=""):
    """What goes through the VPN has changed: the `mode`, the `networks` or both. Who has to do something
    about it? `but`: the router whose network it is."""
    state = call("state")
    active = [d for d in state["devices"] if not d["disabled"] and d["name"] != but]
    split = any(d["kind"] == "client" and (d["own_mode"] or state["info"]["mode"]) == "split" for d in active)
    if mode or networks and split:
        flash(_("Devices learn about this when they reconnect."), "warn")
    routers = [d["name"] for d in active if d["kind"] == "site"]
    if networks and routers:
        flash(_("Add the network to the remote subnets of the other site-to-site routers as well: %(names)s.",
                names=", ".join(routers)), "warn")


def panel_port():
    """The published port. PANEL_PORT may carry an address: 127.0.0.1:9500"""
    return (os.environ.get("PANEL_PORT") or "9500").rsplit(":", 1)[-1]


def behind_proxy():
    return names.switched_on(os.environ.get("BEHIND_PROXY"))


def self_signed():
    """Whether browsers warn about the panel's certificate"""
    return not behind_proxy() and not os.environ.get("PANEL_CERT")

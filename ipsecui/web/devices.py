"""Devices and site-to-site routers: list, details, downloads, setup links."""
from flask import (Blueprint, abort, current_app, flash, make_response, redirect, render_template, request,
                   url_for)

from ..rpc import ApiError
from . import clientfiles
from .auth import current_account, is_admin, login_required
from .common import call, download, is_private, qr_code, self_signed, tell_about_kicked, tell_about_routes, visited_host
from .i18n import _, ngettext, sentences

bp = Blueprint("devices", __name__)

APPLE_TYPE = "application/x-apple-aspen-config"
ANDROID_TYPE = "application/vnd.strongswan.profile"


@bp.before_request
def routers_are_for_administrators():
    """Users look after people's devices. A site-to-site router changes the way of everybody's traffic."""
    name = (request.view_args or {}).get("name")
    if name and current_account() and not is_admin() and call("device.get", name=name)["kind"] == "site":
        abort(403)


def back_to_page(name):
    return redirect(url_for("devices.page", name=name))


def dropped(text, count):
    """ "Password changed. 2 connections were closed." """
    return sentences(text, ngettext("%(num)s connection was closed.", "%(num)s connections were closed.", count)) if count else text


@bp.get("/devices")
@login_required
def index():
    state = call("state")
    if not state["info"]["configured"]:
        return redirect(url_for("admin.welcome"))
    online = {}
    for session in state["sessions"]:
        online.setdefault(session["device"], []).append(session)
    devices = [d for d in state["devices"] if d["kind"] == "client" or is_admin()]
    return render_template("devices.html", active="devices", state=state, info=state["info"],
                           devices=devices, online=online, open_new=request.args.get("new"))


@bp.post("/devices")
@login_required
def add():
    name = request.form.get("name", "").strip()
    kind = "site" if request.form.get("kind") == "site" else "client"
    if kind == "site" and not is_admin():
        abort(403)
    call("device.add", name=name, kind=kind, lan=request.form.get("lan", ""),
         password=request.form.get("password", "").strip() if kind == "client" else "",
         note=request.form.get("note", "").strip(), by=current_account()["login"])
    flash(_("%(name)s is ready. Choose what kind of device it is and follow the steps.", name=name) if kind == "client"
          else _("%(name)s is ready. Enter these values in the router.", name=name), "ok")
    if kind == "site":
        tell_about_routes(but=name)
    return back_to_page(name)


@bp.get("/devices/<name>")
@login_required
def page(name):
    device = call("device.get", name=name)
    if not device["info"]["configured"]:
        return redirect(url_for("admin.welcome"))
    link = current_app.links.current(device)
    url = url_for("devices.setup", token=link[0], _external=True) if link else ""
    return render_template("device.html", active="devices", d=device, info=device["info"],
                           link_url=url, link_expires=link[1] if link else 0, link_qr=qr_code(url) if url else "",
                           link_host=visited_host() if is_private(visited_host()) else "", self_signed=self_signed(),
                           nets=subnets(device), windows_file=clientfiles.windows_filename(device),
                           script_file=clientfiles.script_filename(device))


def subnets(device):
    """Router forms often want address and mask in separate fields."""
    def split(cidr):
        address, _slash, bits = cidr.partition("/")
        mask = (0xFFFFFFFF << (32 - int(bits))) & 0xFFFFFFFF
        return {"cidr": cidr, "address": address, "mask": ".".join(str(mask >> s & 255) for s in (24, 16, 8, 0))}
    return {"lan": [split(n) for n in device["lan"]], "reach": [split(n) for n in device.get("reach", [])]}


@bp.post("/devices/<name>/note")
@login_required
def note(name):
    call("device.update", name=name, note=request.form.get("note", "").strip())
    flash(_("Note saved."), "ok")
    return back_to_page(name)


@bp.post("/devices/<name>/lan")
@login_required
def lan(name):
    result = call("device.update", name=name, lan=request.form.get("lan", ""))
    flash(dropped(_("Subnet saved. Change it in the router as well."), result["kicked"]), "ok")
    if result["moved"]:
        tell_about_routes(but=name)
    return back_to_page(name)


@bp.post("/devices/<name>/mode")
@login_required(admin=True)
def mode(name):
    result = call("device.update", name=name, mode=request.form.get("mode", ""))
    flash(_("Saved. %(name)s follows when it reconnects.", name=name) if result["switched"] and not result["kicked"]
          else _("Saved."), "ok")
    tell_about_kicked(result["kicked"])
    return back_to_page(name)


@bp.post("/devices/<name>/password")
@login_required
def password(name):
    result = call("device.password", name=name, password=request.form.get("password", "").strip())
    current_app.links.revoke(name)
    flash(dropped(_("Changed. Set the device up again with the new password."), result["kicked"]), "ok")
    return back_to_page(name)


@bp.post("/devices/<name>/disable")
@login_required
def disable(name):
    result = call("device.disable", name=name)
    current_app.links.revoke(name)
    flash(dropped(_("%(name)s is locked out.", name=name), result["kicked"]), "ok")
    return back_to_page(name)


@bp.post("/devices/<name>/enable")
@login_required
def enable(name):
    call("device.enable", name=name)
    flash(_("%(name)s may connect again. Its password and configuration still work.", name=name), "ok")
    return back_to_page(name)


@bp.post("/devices/<name>/delete")
@login_required
def delete(name):
    result = call("device.delete", name=name)
    current_app.links.revoke(name)
    flash(dropped(_("%(name)s was deleted.", name=name), result["kicked"]), "ok")
    return redirect(url_for("devices.index"))


@bp.post("/sessions/disconnect")
@login_required
def disconnect():
    kind = request.form.get("kind", "")         # the agent makes sure that the connection is of this kind
    if kind not in ("ikev2", "l2tp") and not is_admin():
        abort(403)
    result = call("session.kick", id=request.form.get("id", ""), kind=kind)
    flash(_("Disconnected. A device that reconnects by itself may be back in seconds. Disable it to keep it out."), "ok")
    if request.form.get("back") == "device" and result["device"]:
        return back_to_page(result["device"])
    return redirect(url_for("admin.home"))


# ---------------------------------------------------------------------- downloads
def client_file(device, what):
    """(data, file name, type) of one of a device's configuration files."""
    info, ca = device["info"], call("ca")
    if not info["configured"]:
        abort(404)
    name = device["name"]
    if what == "ca.crt":
        return ca, "ca.crt", "application/x-x509-ca-cert"
    if device["kind"] == "site":
        if what == "script":
            return clientfiles.site_script(device, info), clientfiles.script_filename(device), "text/x-shellscript"
    elif what == "apple":
        return clientfiles.apple_profile(device, info, ca), name + ".mobileconfig", APPLE_TYPE
    elif what == "android":
        return clientfiles.android_profile(device, info, ca), name + ".sswan", ANDROID_TYPE
    elif what == "windows":
        return clientfiles.windows_script(device, info, ca), clientfiles.windows_filename(device), "application/octet-stream"
    elif what == "script":
        return clientfiles.client_script(device, info, ca), clientfiles.script_filename(device), "text/x-shellscript"
    abort(404)


@bp.get("/devices/<name>/files/<what>")
@login_required
def file(name, what):
    return download(*client_file(call("device.get", name=name), what))


@bp.get("/ca.crt")
@login_required
def ca_certificate():
    return download(call("ca"), "ca.crt", "application/x-x509-ca-cert")


# ---------------------------------------------------------------------- setup links
@bp.post("/devices/<name>/link")
@login_required
def create_link(name):
    device = call("device.get", name=name)
    if device["kind"] != "client" or device["disabled"]:
        abort(404)
    current_app.links.create(device)
    return redirect(url_for("devices.page", name=name) + "#link")


@bp.post("/devices/<name>/link/revoke")
@login_required
def revoke_link(name):
    current_app.links.revoke(name)
    flash(_("The link no longer works."), "ok")
    return back_to_page(name)


def linked_device(token):
    """The device this link sets up. Everything else ends at a page that says it no longer works."""
    name, link = current_app.links.name(token), None
    if name:
        try:
            device = call("device.get", name=name)
            link = current_app.links.current(device)
        except ApiError as exc:
            if exc.code != "not_found":
                raise
    if not link or link[0] != token:
        abort(make_response(render_template("setup_expired.html"), 404))
    return device


@bp.get("/setup/<token>")
def setup(token):
    """The page behind a setup link: no login, one device, its files."""
    device = linked_device(token)
    agent = request.user_agent.string
    system = next((name for name, marks in (
        ("ios", ("iPhone", "iPad", "iPod")), ("android", ("Android",)), ("windows", ("Windows",)),
        ("mac", ("Macintosh",)), ("linux", ("Linux",))) if any(m in agent for m in marks)), "")
    return render_template("setup_device.html", d=device, info=device["info"], token=token, system=system,
                           windows_file=clientfiles.windows_filename(device),
                           script_file=clientfiles.script_filename(device))


@bp.get("/setup/<token>/<what>")
def setup_file(token, what):
    return download(*client_file(linked_device(token), what))

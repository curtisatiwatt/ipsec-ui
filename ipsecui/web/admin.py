"""Pages for administrators: overview, first-run setup, settings, panel users, logs."""
import os
import shutil

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, session, url_for

from .. import names
from . import chart
from .accounts import MIN_PASSWORD, ROLES, password_problem, valid_login
from .auth import NAME_LENGTH, current_account, explain_password, is_admin, login_required, role_name
from .common import call, is_private, panel_port, refuse, tell_about_kicked, tell_about_routes, visited_host
from .i18n import _

bp = Blueprint("admin", __name__)

LOG_LINES = ("100", "300", "1000", "5000")
LOG_SOURCES = ("strongswan", "xl2tpd", "pppd", "agent", "panel", "nginx")


@bp.before_request
def finish_setup_first():
    """Until the server knows its own address there is nothing useful to show."""
    if request.endpoint in ("admin.home", "admin.settings") and current_account():
        if not call("info")["configured"]:
            return redirect(url_for("admin.welcome"))
    return None


# ---------------------------------------------------------------------- overview
def machine():
    """Load, memory and disk of the machine the container runs on."""
    memory = {}
    with open("/proc/meminfo") as fh:
        for line in fh:
            key, value = line.split(":", 1)
            memory[key] = int(value.split()[0]) * 1024
    with open("/proc/uptime") as fh:
        uptime = int(float(fh.read().split()[0]))
    disk = shutil.disk_usage(current_app.accounts.file.path.rsplit("/", 1)[0])
    return {"load": os.getloadavg(), "cpus": os.cpu_count() or 1, "uptime": uptime,
            "memory_total": memory["MemTotal"], "memory_used": memory["MemTotal"] - memory.get("MemAvailable", 0),
            "disk_total": disk.total, "disk_used": disk.used}


@bp.get("/")
@login_required
def home():
    if not is_admin():
        return redirect(url_for("devices.index"))
    state = call("state")
    services = {s["name"]: s for s in state["services"]}
    return render_template("home.html", active="home", state=state, info=state["info"], services=services,
                           traffic=chart.hourly(state["traffic"], state["now"]), machine=machine())


# ---------------------------------------------------------------------- first-run setup
@bp.route("/welcome", methods=["GET", "POST"])
@login_required
def welcome():
    if call("info")["configured"]:
        return redirect(url_for("admin.home"))
    if not is_admin():
        refuse(_("An administrator has to finish the setup first."))
    if request.method == "POST":
        call("settings.update", host=request.form.get("host", ""), mode=request.form.get("mode", ""))
        flash(_("The VPN is running. Add your first device."), "ok")
        return redirect(url_for("devices.index", new=1))
    # the address the administrator is using right now is usually the right one
    host = visited_host()
    host = host if names.valid_host(host) and host != "127.0.0.1" else ""
    return render_template("welcome.html", active="welcome", info=call("info"), host=host, private=is_private(host))


# ---------------------------------------------------------------------- settings
@bp.get("/settings")
@login_required(admin=True)
def settings():
    state = call("state")
    return render_template("settings.html", active="settings", state=state, info=state["info"],
                           services={s["name"]: s for s in state["services"]}, psk=call("l2tp.key"),
                           panel_port=panel_port())


@bp.post("/settings/<section>")
@login_required(admin=True)
def save_settings(section):
    form = request.form
    if section == "server":
        values = {"vpn_name": form.get("vpn_name", "").strip()}
        if "host" in form:
            values["host"] = form["host"]
    elif section == "traffic":
        values = {"mode": form.get("mode", ""), "networks": form.get("networks", ""), "dns": form.get("dns", ""),
                  "isolate": "isolate" in form}
    elif section == "mode":                 # the switch on the overview page
        values = {"mode": form.get("mode", "")}
    elif section == "l2tp":
        values = {"l2tp": "enabled" in form}
    else:
        abort(404)
    result = call("settings.update", **values)
    changed = result["changed"]
    flash(_("Saved."), "ok")
    if "address" in changed:
        flash(_("Devices still have the old address or name. Set them up again with a fresh download."), "warn")
    if "mode" in changed or "routes" in changed:
        tell_about_routes(mode="mode" in changed and not result["kicked"], networks="routes" in changed)
    tell_about_kicked(result["kicked"])
    return redirect(url_for("admin.home" if section == "mode" else "admin.settings"))


@bp.post("/settings/l2tp/key")
@login_required(admin=True)
def rotate_l2tp_key():
    call("l2tp.key", rotate=True)
    flash(_("New L2TP key. Every L2TP device needs it before it can connect again."), "ok")
    return redirect(url_for("admin.settings"))


@bp.post("/services/restart")
@login_required(admin=True)
def restart_service():
    name = request.form.get("name", "")
    call("service.restart", name=name)
    flash(_("%(name)s was restarted.", name={"strongswan": "strongSwan"}.get(name, name)), "ok")
    return redirect(url_for("admin.settings"))


@bp.get("/logs")
@login_required(admin=True)
def logs():
    lines = request.args.get("lines")
    lines = lines if lines in LOG_LINES else "300"
    source = request.args.get("source", "")
    source = source if source in LOG_SOURCES else ""
    return render_template("logs.html", active="logs", entries=call("logs", lines=lines, source=source),
                           lines=lines, line_choices=LOG_LINES, source=source, sources=LOG_SOURCES)


# ---------------------------------------------------------------------- panel users
@bp.get("/users")
@login_required(admin=True)
def users():
    return render_template("users.html", active="users", accounts=current_app.accounts.all(),
                           min_password=MIN_PASSWORD, open_new=request.args.get("new"))


@bp.post("/users")
@login_required(admin=True)
def add_user():
    login = request.form.get("login", "").strip()
    role = request.form.get("role", "user")
    problem = password_problem(request.form.get("password", ""), request.form.get("again", ""))
    if role not in ROLES:
        abort(400)
    if not valid_login(login):
        error = _("Login names are 2-32 letters, digits and . _ @ - and start with a letter or digit.")
    elif current_app.accounts.get(login):
        error = _("There already is a user named %(name)s.", name=login)
    else:
        error = explain_password(problem) if problem else None
    if error:
        flash(error, "error")
        return redirect(url_for("admin.users", new=1))
    current_app.accounts.update(login, password=request.form["password"], role=role, create=True,
                                name=request.form.get("name", "").strip()[:NAME_LENGTH],
                                created_by=current_account()["login"])
    flash(_("%(role)s %(name)s was created. Tell them the address of this panel, the login name and the password; "
            "they can change it under My account.", role=role_name(role), name=login), "ok")
    return redirect(url_for("admin.users"))


def change_accounts(change, *args, **values):
    """The pages check everything, but another administrator may have been faster."""
    try:
        change(*args, **values)
    except (KeyError, ValueError):
        abort(409)


def _find_user(login):
    account = current_app.accounts.get(login)
    if not account:
        abort(404)
    is_self = login == current_account()["login"]
    return account, is_self, current_app.accounts.admins() == [login]


@bp.route("/users/<login>", methods=["GET", "POST"])
@login_required(admin=True)
def user(login):
    account, is_self, last_admin = _find_user(login)
    if request.method == "GET":
        return render_template("user.html", active="users", login=login, account=account, is_self=is_self,
                               last_admin=last_admin, min_password=MIN_PASSWORD)
    role = request.form.get("role", account["role"])
    password, again = request.form.get("password", ""), request.form.get("again", "")
    problem = password_problem(password, again) if password or again else None
    if role not in ROLES or (role != account["role"] and (is_self or last_admin)):
        abort(400)
    if problem:
        flash(explain_password(problem), "error")
        return redirect(url_for("admin.user", login=login))
    change_accounts(current_app.accounts.update, login, role=role, password=password or None,
                    name=request.form.get("name", "").strip()[:NAME_LENGTH])
    if is_self and password:
        session.clear()
        flash(_("Password changed. Log in with the new one."), "ok")
        return redirect(url_for("auth.login"))
    flash(_("%(name)s was updated and has to log in again.", name=login) if password or role != account["role"]
          else _("%(name)s was updated.", name=login), "ok")
    return redirect(url_for("admin.users"))


@bp.post("/users/<login>/delete")
@login_required(admin=True)
def delete_user(login):
    _account, is_self, last_admin = _find_user(login)
    if is_self or last_admin:
        abort(400)
    change_accounts(current_app.accounts.delete, login)
    flash(_("%(name)s was deleted and logged out.", name=login), "ok")
    return redirect(url_for("admin.users"))

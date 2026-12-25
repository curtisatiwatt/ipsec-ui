"""The Flask application: sessions, security headers, template helpers. Pages live in auth.py,
devices.py and admin.py."""
import os
import time

from flask import Flask, flash, g, redirect, render_template, request, url_for
from markupsafe import Markup
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from .. import __version__, names
from ..rpc import ApiError, Client
from . import admin, auth, devices, i18n
from .accounts import Accounts, SetupLinks, session_secret
from .common import behind_proxy, mode_name, panel_port
from .i18n import _
from .icons import icon
from .messages import explain

AGENT_SOCKET = os.environ.get("IPSECUI_SOCKET", "/run/ipsec-ui/agent.sock")
PROJECT_URL = "https://github.com/curtisatiwatt/ipsec-ui"


def create_app(agent=None):
    app = Flask(__name__)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)       # nginx in front, see agent/frontend.py
    app.config.update(
        SESSION_COOKIE_NAME="ipsecui",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=12 * 3600,
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    app.secret_key = session_secret()
    app.agent = agent or Client(AGENT_SOCKET)
    app.accounts = Accounts()
    app.links = SetupLinks()

    i18n.init_app(app)
    app.register_blueprint(auth.bp)
    app.register_blueprint(devices.bp)
    app.register_blueprint(admin.bp)
    app.before_request(auth.check_csrf)
    app.after_request(security_headers)
    app.register_error_handler(ApiError, on_api_error)
    app.register_error_handler(HTTPException, on_http_error)
    _template_helpers(app)
    _first_start(app)
    return app


def _first_start(app):
    password = app.accounts.bootstrap(os.environ)
    if password:
        address = "https://%s:%s" % (os.environ.get("VPN_HOST") or "<address of this server>", panel_port())
        line = "=" * 64
        print("\n".join(["", line, "  The panel is ready.", "",
                         "    Address    " + ("as set in your reverse proxy" if behind_proxy() else address), "    User       admin",
                         "    Password   " + password, "",
                         "  Shown once. Change it in the panel under My account.", line, ""]), flush=True)


# ---------------------------------------------------------------------- responses
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def on_api_error(exc):
    text = explain(exc)
    if request.method == "GET":             # a page that fails must not redirect to itself
        code = 404 if exc.code == "not_found" else 502
        return render_template("error.html", code=code, message=text), code
    flash(text, "warn" if exc.code == "strongswan_down" else "error")
    back = request.referrer or ""
    return redirect(back if back.startswith(request.host_url) else url_for("admin.home"))


def on_http_error(exc):
    texts = {404: _("There is nothing at this address."), 403: _("Only administrators may do this."),
             409: _("Somebody else was faster. Reload the page and look again."),
             429: _("Too many requests. Wait a moment and try again.")}
    text = g.get("error_text") or texts.get(exc.code) or exc.description
    return render_template("error.html", code=exc.code, message=text), exc.code


# ---------------------------------------------------------------------- templates
def _template_helpers(app):
    static = os.path.join(app.root_path, "static")
    version = int(max(os.path.getmtime(os.path.join(static, f)) for f in os.listdir(static)))

    @app.context_processor
    def values():
        return {
            "csrf": lambda: Markup('<input type="hidden" name="csrf" value="%s">') % auth.csrf_token(),
            "me": auth.current_account(), "is_admin": auth.is_admin(), "role_name": auth.role_name,
            "mode_name": mode_name, "sentences": i18n.sentences,
            "asset_v": version, "app_version": __version__, "project_url": PROJECT_URL,
            "html_lang": i18n.html_lang(), "language": i18n.language(), "languages": i18n.LANGUAGES,
            "patterns": names,
        }

    app.jinja_env.globals.update(icon=icon)
    app.jinja_env.filters.update(
        size=size, duration=duration, datetime=datetime, percent=percent,
        # address and mask in one row of a table of router fields
        site_row=lambda net, label: (label, "%(address)s / %(mask)s" % net))


def size(count):
    count = float(count or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if count < 1024 or unit == "TB":
            return "%.0f %s" % (count, unit) if unit == "B" or count >= 100 else "%.1f %s" % (count, unit)
        count /= 1024


def duration(seconds):
    """Two units at most: "3 d 4 h"."""
    seconds = int(seconds or 0)
    units = [(86400, _("%(num)s d")), (3600, _("%(num)s h")), (60, _("%(num)s min")), (1, _("%(num)s s"))]
    parts = []
    for length, text in units:
        if seconds >= length or (length == 1 and not parts):
            parts.append(text % {"num": seconds // length})
            seconds %= length
        elif parts:
            break
    return " ".join(parts[:2])


def datetime(timestamp, fmt="full"):
    """A <time> that app.js shows in the viewer's time zone; UTC without JavaScript."""
    if not timestamp:
        return Markup('<span class="text-secondary">—</span>')
    text = time.strftime("%Y-%m-%d %H:%M:%S UTC" if fmt == "log" else "%Y-%m-%d %H:%M UTC", time.gmtime(int(timestamp)))
    return Markup('<time data-ts="%d" data-fmt="%s">%s</time>') % (int(timestamp), fmt, text)


def percent(part, total):
    return min(100, round(100.0 * part / total)) if total else 0

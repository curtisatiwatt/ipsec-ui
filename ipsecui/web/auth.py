"""Logging in and out, one's own account, the language switch."""
import contextlib
import functools
import hmac
import ipaddress
import re
import secrets
import threading
import time

from flask import (Blueprint, abort, current_app, flash, g, redirect, render_template, request, session,
                   url_for)
from werkzeug.security import check_password_hash

from .accounts import MIN_PASSWORD, password_problem
from .i18n import COOKIE, LANGUAGES, _

bp = Blueprint("auth", __name__)

LOCK_AFTER, LOCK_SECONDS = 5, 15 * 60
NAME_LENGTH = 60


def role_name(role):
    return {"admin": _("Administrator"), "user": _("User")}[role]


# ---------------------------------------------------------------------- failed logins
class _Throttle:
    """Counts failures per client address. In memory: one worker process, and a restart is as
    good a reason as any to forget."""

    def __init__(self):
        self._fails = {}
        self._lock = threading.Lock()

    @staticmethod
    def _who(address):
        """Whoever has one IPv6 address has at least a /64 of them."""
        return str(ipaddress.ip_network(address + "/64", strict=False)) if ":" in address else address

    def locked(self, address):
        now = time.time()
        with self._lock:
            for key in [k for k, times in self._fails.items() if now - times[-1] > LOCK_SECONDS]:
                del self._fails[key]
            recent = [t for t in self._fails.get(self._who(address), []) if now - t < LOCK_SECONDS]
        return len(recent) >= LOCK_AFTER

    def fail(self, address):
        with self._lock:
            times = self._fails.setdefault(self._who(address), [])
            times.append(time.time())
            del times[:-LOCK_AFTER]


throttle = _Throttle()


# ---------------------------------------------------------------------- sessions
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    if request.method == "POST" and not hmac.compare_digest(
            request.form.get("csrf", "").encode(), (session.get("csrf") or secrets.token_hex()).encode()):
        g.error_text = _("This form has expired. Reload the page and try again.")
        abort(400)


def current_account():
    """The logged-in account with its login name, or None."""
    if "me" not in g:
        g.me = None
        login = session.get("user")
        account = current_app.accounts.get(login) if login else None
        if account and hmac.compare_digest(session.get("ver", ""), account["ver"]) \
                and session.get("id", "") not in account.get("ended", {}):
            g.me = dict(account, login=login)
    return g.me


def is_admin():
    me = current_account()
    return bool(me and me["role"] == "admin")


def login_required(view=None, *, admin=False):
    if view is None:
        return functools.partial(login_required, admin=admin)

    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not current_account():
            return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
        if admin and not is_admin():
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def local_path(target):
    """Only paths on this site. Browsers take "//evil.example" and "/\\evil.example" for another
    site, and they drop tabs and line breaks before they look."""
    return target if re.fullmatch(r"/(?![/\\])[!-~]*", target or "") else None


# ---------------------------------------------------------------------- pages
@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        address = request.remote_addr or "?"
        if throttle.locked(address):
            flash(_("Too many failed attempts. Try again in 15 minutes."), "error")
            return render_template("login.html"), 429
        name = request.form.get("username", "").strip()
        account = current_app.accounts.verify(name, request.form.get("password", ""))
        if account:
            with contextlib.suppress(OSError):          # a full disk must not lock anyone out
                current_app.accounts.update(name, last_login=int(time.time()), last_ip=address)
            session.clear()
            session.permanent = True
            session["user"], session["ver"], session["id"] = name, account["ver"], secrets.token_hex(8)
            return redirect(local_path(request.args.get("next")) or url_for("admin.home"))
        throttle.fail(address)
        print("failed login for %r from %s" % (name[:32], address), flush=True)
        flash(_("Wrong user name or password."), "error")
    elif current_account():
        return redirect(url_for("admin.home"))
    return render_template("login.html")


@bp.post("/logout")
def logout():
    me = current_account()
    if me:
        with contextlib.suppress(OSError):
            current_app.accounts.end_session(me["login"], session.get("id", ""),
                                             int(time.time() + current_app.permanent_session_lifetime.total_seconds()))
    session.clear()
    return redirect(url_for("auth.login"))


@bp.get("/language/<code>")
def set_language(code):
    if code not in LANGUAGES:
        abort(404)
    resp = redirect(local_path(request.args.get("next")) or url_for("admin.home"))
    resp.set_cookie(COOKIE, code, max_age=365 * 86400, httponly=True, samesite="Lax",
                    secure=current_app.config["SESSION_COOKIE_SECURE"])
    return resp


def explain_password(problem):
    return _("The password needs at least %(num)s characters.", num=MIN_PASSWORD) if problem == "short" \
        else _("The two passwords differ.")


@bp.route("/account", methods=["GET", "POST"])
@login_required
def account():
    me = current_account()
    accounts = current_app.accounts
    if request.method == "POST":
        if request.form.get("what") == "name":
            accounts.update(me["login"], name=request.form.get("name", "").strip()[:NAME_LENGTH])
            flash(_("Name saved."), "ok")
        else:
            password = request.form.get("password", "")
            problem = password_problem(password, request.form.get("again", ""))
            if not check_password_hash(me["hash"], request.form.get("current", "")):
                flash(_("The current password is wrong."), "error")
            elif problem:
                flash(explain_password(problem), "error")
            else:
                accounts.update(me["login"], password=password)
                session.clear()
                flash(_("Password changed. Log in with the new one."), "ok")
                return redirect(url_for("auth.login"))
        return redirect(url_for("auth.account"))
    return render_template("account.html", active="account", min_password=MIN_PASSWORD)

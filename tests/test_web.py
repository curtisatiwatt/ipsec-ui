import json
import plistlib
import re

import pytest

from conftest import PASSWORD


# ------------------------------------------------------------------ logging in
def test_every_page_needs_a_login(app, anonymous):
    open_to_all = {"auth.login", "auth.set_language", "devices.setup", "devices.setup_file", "static"}
    for rule in app.url_map.iter_rules():
        if rule.endpoint in open_to_all or "GET" not in rule.methods:
            continue
        path = re.sub(r"<[^>]+>", "x", rule.rule)
        resp = anonymous.client.get(path, base_url="https://vpn.example.com")
        assert resp.status_code == 302 and "/login" in resp.location, path


def test_login_and_logout(admin):
    assert "Overview" in admin.text
    admin.post("/logout")
    assert "Log in" in admin.text
    admin.get("/devices")
    assert 'id="password"' in admin.text


def test_after_logging_out_the_cookie_is_worthless(admin, new_browser):
    copy, other = new_browser(), new_browser()
    copy.client.set_cookie("ipsecui", admin.client.get_cookie("ipsecui", domain="vpn.example.com").value, domain="vpn.example.com", secure=True)
    other.login()
    assert "Overview" in copy.get("/").get_data(as_text=True)
    admin.post("/logout")
    assert 'id="password"' in copy.get("/").get_data(as_text=True)
    assert "Overview" in other.get("/").get_data(as_text=True)          # that was another login


def test_failed_logins_lock_the_address(anonymous):
    for _ in range(5):
        assert anonymous.login(password="wrong").status_code == 200
    assert "Wrong user name or password" in anonymous.text
    assert anonymous.login().status_code == 429                         # even with the right one


def test_ipv6_visitors_count_as_a_network():
    from ipsecui.web.auth import _Throttle
    throttle = _Throttle()
    for i in range(5):
        throttle.fail("2001:db8:1:1::%d" % i)
    assert throttle.locked("2001:db8:1:1::99") and not throttle.locked("2001:db8:1:2::1") and not throttle.locked("192.0.2.1")


def test_logging_in_with_a_full_disk(app, new_browser, monkeypatch):
    from ipsecui.web import accounts

    def full(path, data):
        raise OSError(28, "No space left on device")
    app.engine.settings_update(host="vpn.example.com")
    monkeypatch.setattr(accounts, "_write", full)
    browser = new_browser()
    browser.login()
    assert "Overview" in browser.text


def test_where_a_login_leads(new_browser):
    for target, expected in (("/devices?new=1", "/devices?new=1"), ("//evil.example", "/"), ("/\\evil.example", "/"), ("https://evil.example", "/"),
                             ("/\t/evil.example", "/"), ("/\n/evil.example", "/"), ("\t//evil.example", "/"), ("/ /evil.example", "/")):
        browser = new_browser()
        browser.get("/login")
        resp = browser.client.post("/login", base_url="https://vpn.example.com", query_string={"next": target},
                                   data={"csrf": browser.token, "username": "admin", "password": PASSWORD})
        assert resp.location == expected, target


def test_forms_need_their_token(admin):
    for token in ("guessed", "", "é"):
        admin.token = token
        assert admin.post("/devices", name="laptop").status_code == 400
        assert "expired" in admin.text


def test_headers(admin):
    headers = admin.get("/").headers
    assert "script-src 'self'" in headers["Content-Security-Policy"] and headers["Cache-Control"] == "no-store"
    cookie = admin.client.get_cookie("ipsecui", domain="vpn.example.com")
    assert cookie.secure and cookie.http_only and cookie.same_site == "Lax"


# ------------------------------------------------------------------ first-run setup
def test_setup_comes_first(app, new_browser):
    browser = new_browser()
    browser.login()
    assert "How do devices reach this server?" in browser.text and 'value="vpn.example.com"' in browser.text
    browser.post("/welcome", host="not a host", mode="split")
    assert "is not a domain name" in browser.text and not app.engine.info()["configured"]
    browser.get("/devices")
    assert "How do devices reach this server?" in browser.text
    browser.post("/welcome", host="VPN.Example.com", mode="full")
    assert "Add your first device" in browser.text
    assert app.engine.info()["host"] == "vpn.example.com" and app.engine.info()["mode"] == "full"
    browser.get("/welcome")
    assert "Overview" in browser.text                                   # only once


# ------------------------------------------------------------------ devices
def test_device_from_start_to_end(admin):
    admin.post("/devices", name="laptop", kind="client", note="<b>Bob</b>")
    assert "laptop is ready" in admin.text and "&lt;b&gt;Bob" in admin.text and "<b>Bob" not in admin.text
    assert "10.86.1.10" in admin.text
    admin.post("/devices", name="laptop", kind="client")
    assert "already exists" in admin.text
    admin.post("/devices/laptop/note", note="Carol")
    assert 'value="Carol"' in admin.text
    admin.post("/devices/laptop/disable")
    assert "is locked out" in admin.text and "is disabled and cannot connect" in admin.text
    admin.post("/devices/laptop/enable")
    admin.post("/devices/laptop/password", password="chosen-by-hand")
    assert "chosen-by-hand" in admin.text
    admin.post("/devices/laptop/delete")
    assert "No devices yet" in admin.text
    assert admin.get("/devices/laptop").status_code == 404


def test_site(admin):
    admin.post("/devices", name="depot", kind="site", lan="10.86.3.0/24")
    assert "overlaps with 10.86.x.x (VPN)" in admin.text
    admin.post("/devices", name="depot", kind="site", lan="192.168.50.0/24")
    assert "192.168.50.0 / 255.255.255.0" in admin.text and "10.86.0.0 / 255.255.0.0" in admin.text
    admin.post("/devices/depot/lan", lan="192.168.51.0/24")
    assert "192.168.51.0 / 255.255.255.0" in admin.text
    script = admin.get("/devices/depot/files/script").get_data(as_text=True)
    assert "local_ts = 192.168.51.0/24" in script and 'id-local = "depot"' in script
    assert admin.get("/devices/depot/files/apple").status_code == 404


def test_who_has_to_know_about_a_new_network(admin):
    admin.post("/devices", name="phone", kind="client")
    admin.post("/devices", name="depot", kind="site", lan="192.168.50.0/24")
    assert "is ready" in admin.text and "alert-warning" not in admin.text           # everything goes through the VPN anyway
    admin.post("/devices", name="lab", kind="site", lan="192.168.51.0/24")
    assert "other site-to-site routers as well: depot" in admin.text and "when they reconnect" not in admin.text
    admin.post("/settings/mode", mode="split")
    assert "Overview" in admin.text and "Saved." in admin.text
    admin.post("/devices/lab/lan", lan="192.168.52.0/24")
    assert "learn about this when they reconnect" in admin.text and "routers as well: depot" in admin.text
    admin.post("/settings/traffic", mode="split", networks="192.168.1.0/24", dns="")
    assert "learn about this when they reconnect" in admin.text and "routers as well: depot, lab" in admin.text
    admin.post("/settings/traffic", mode="split", networks="192.168.1.0/24", dns="1.1.1.1")
    assert "Saved." in admin.text and "alert-warning" not in admin.text


def test_the_mode_of_one_device(admin, app):
    admin.post("/devices", name="office-pc", kind="client")
    assert "As for everybody: Everything" in admin.text
    admin.post("/devices/office-pc/mode", mode="split")
    assert "office-pc follows when it reconnects" in admin.text
    assert app.engine.device_get("office-pc")["info"]["mode"] == "split"
    admin.get("/devices")
    assert re.search(r'badge[^>]*>Only the VPN itself', admin.text)
    admin.get("/")
    assert "1 device has its own setting" in admin.text and 'id="mode-full" value="full" checked' in admin.text
    admin.post("/devices/office-pc/mode", mode="")
    assert app.engine.device_get("office-pc")["info"]["mode"] == "full"
    app.engine.swan.connected = [{"id": "3", "kind": "ikev2", "device": "office-pc", "address": "10.86.1.10", "remote": "198.51.100.1",
                                  "seconds": 5, "cipher": "", "rx": 0, "tx": 0, "everything": True}]
    admin.post("/devices/office-pc/mode", mode="split")
    assert "1 device was disconnected" in admin.text and "Saved. office-pc" not in admin.text


def test_a_new_mode_for_everybody(admin, app):
    app.engine.device_add("pc")
    app.engine.device_add("depot", kind="site", lan="192.168.50.0/24")
    app.engine.swan.connected = [{"id": "3", "kind": "ikev2", "device": "pc", "address": "10.86.1.10", "remote": "198.51.100.1",
                                  "seconds": 5, "cipher": "", "rx": 0, "tx": 0, "everything": True}]
    admin.post("/settings/traffic", mode="split", networks="192.168.1.0/24", dns="")            # two changes at once
    assert "1 device was disconnected" in admin.text and "routers as well: depot" in admin.text
    admin.post("/settings/mode", mode="full")
    assert "learn about this when they reconnect" in admin.text and "disconnected" not in admin.text and "routers as well" not in admin.text


def test_apple_profile(admin, app):
    app.engine.settings_update(mode="split")
    admin.post("/devices", name="bob@home", kind="client")
    data = admin.get("/devices/bob@home/files/apple").get_data()
    profile = plistlib.loads(data)
    ca, vpn = profile["PayloadContent"]
    assert ca["PayloadContent"][:1] == b"\x30"
    ike = vpn["IKEv2"]
    assert (ike["RemoteAddress"], ike["LocalIdentifier"], ike["AuthName"]) == ("vpn.example.com", "bob@home", "bob@home")
    assert ike["AuthPassword"] == app.engine.device_get("bob@home")["password"]
    assert ike["ServerCertificateIssuerCommonName"] == app.engine.pki.ca_name()
    app.engine.settings_update(mode="split")
    assert admin.get("/devices/bob@home/files/apple").get_data() == data            # it is up to the server
    admin.post("/devices/bob@home/password", password="another-password")
    again = plistlib.loads(admin.get("/devices/bob@home/files/apple").get_data())
    assert again != profile and again["PayloadUUID"] == profile["PayloadUUID"]       # replaces the old one on the device


def test_other_files(admin, app):
    app.engine.settings_update(mode="split")
    admin.post("/devices", name="pc", kind="client")
    android = json.loads(admin.get("/devices/pc/files/android").get_data())
    assert "split-tunneling" not in android
    assert android["type"] == "ikev2-eap" and android["remote"]["addr"] == "vpn.example.com" and android["local"]["eap_id"] == "pc"
    windows = admin.get("/devices/pc/files/windows").get_data()
    windows.decode("ascii")
    assert b"\r\n" in windows and b"__" not in windows and windows.count(b"10.86.") == 1      # the rest comes from the server
    assert b"$user     = 'pc'" in windows and app.engine.device_get("pc")["password"].encode() in windows
    app.engine.settings_update(mode="full")
    assert admin.get("/devices/pc/files/windows").get_data() == windows
    assert json.loads(admin.get("/devices/pc/files/android").get_data())["split-tunneling"] == {"block-ipv6": True}
    admin.post("/devices", name="a__PASSWORD__", kind="client", password="my__CA__password")     # like the gaps in the template
    assert b"$user     = 'a__PASSWORD__'\r\n$password = 'my__CA__password'\r\n" in admin.get("/devices/a__PASSWORD__/files/windows").get_data()
    assert admin.get("/ca.crt").get_data().startswith(b"-----BEGIN CERTIFICATE")
    assert admin.get("/devices/pc/files/nonsense").status_code == 404


def test_disconnecting(admin, app):
    app.engine.device_add("laptop")
    app.engine.swan.connected = [{"id": "3", "kind": "ikev2", "device": "laptop", "address": "10.86.1.10", "remote": "198.51.100.1",
                                  "seconds": 5, "cipher": "", "rx": 0, "tx": 0}]
    admin.get("/")
    assert "198.51.100.1" in admin.text
    admin.post("/sessions/disconnect", id="3", kind="ikev2", back="device")
    assert app.engine.swan.terminated == ["3"] and "Disconnected" in admin.text
    admin.post("/sessions/disconnect", id="3", kind="ikev2")
    assert "already gone" in admin.text


# ------------------------------------------------------------------ setup links
def test_setup_link(admin, new_browser, app):
    admin.post("/devices", name="phone", kind="client")
    admin.post("/devices", name="secret", kind="client")
    admin.post("/devices/phone/link")
    link = re.search(r'value="https://vpn\.example\.com(/setup/[^"]+)"', admin.text).group(1)
    visitor = new_browser()
    visitor.get(link, headers={"User-Agent": "Mozilla/5.0 (Linux; Android 16; Pixel 10)"})
    assert re.search(r'class="nav-link active"[^>]*>.*?Android', visitor.text, re.S)
    assert visitor.get(link + "/apple").status_code == 200
    assert visitor.get(link + "/script").status_code == 200
    assert "secret" not in visitor.get(link).get_data(as_text=True).replace("secret-", "")
    for change in ("/devices/phone/link", "/devices/phone/password", "/devices/phone/disable"):
        admin.post("/devices/phone/link")
        link = re.search(r'value="https://vpn\.example\.com(/setup/[^"]+)"', admin.text).group(1)
        admin.post(change)
        assert visitor.get(link).status_code == 404, change


def test_the_command_line_ends_a_link_too(admin, new_browser, app):
    """It knows nothing of links. One that got around must not hand out the new password."""
    engine, visitor = app.engine, new_browser()
    engine.device_add("phone")

    def link():
        return "/setup/" + app.links.create(engine.device_get("phone"))
    current = link()
    engine.device_password("phone")
    assert visitor.get(current).status_code == 404 == visitor.get(current + "/apple").status_code and "no longer works" in visitor.text
    admin.get("/devices/phone")
    assert "/setup/" not in admin.text and "Create QR code" in admin.text
    current = link()
    engine.device_disable("phone")
    assert visitor.get(current).status_code == 404 and "no longer works" in visitor.text
    engine.device_enable("phone")
    current = link()
    engine.device_delete("phone")
    assert visitor.get(current).status_code == 404 and "no longer works" in visitor.text and "phone" not in visitor.text
    engine.device_add("phone")
    assert visitor.get(current).status_code == 404


def test_a_link_nobody_else_can_open(admin, new_browser):
    admin.post("/devices", name="phone", kind="client")
    admin.post("/devices/phone/link")
    assert "The link begins with" not in admin.text
    tunnel = new_browser("https://127.0.0.1:9500")
    tunnel.login()
    tunnel.get("/devices/phone")
    assert "https://127.0.0.1:9500/setup/" in tunnel.text and "The link begins with 127.0.0.1" in tunnel.text


def test_setup_link_expires(admin, new_browser, app, monkeypatch):
    from ipsecui.web import accounts
    admin.post("/devices", name="phone", kind="client")
    token = app.links.create(app.engine.device_get("phone"))
    assert new_browser().get("/setup/" + token).status_code == 200
    later = accounts.time.time() + accounts.LINK_SECONDS + 1
    monkeypatch.setattr(accounts.time, "time", lambda: later)
    assert new_browser().get("/setup/" + token).status_code == 404


# ------------------------------------------------------------------ roles
@pytest.fixture
def helper(admin, new_browser):
    admin.post("/users", login="helper", password="another long one", again="another long one", role="user")
    assert "User helper was created" in admin.text
    browser = new_browser()
    browser.login("helper", "another long one")
    return browser


def test_users_manage_devices_and_nothing_else(helper):
    assert "No devices yet" in helper.text                              # their start page
    helper.post("/devices", name="tablet", kind="client")
    assert "tablet is ready" in helper.text
    for path in ("/settings", "/logs", "/users", "/users/admin"):
        assert helper.get(path).status_code == 403, path
    helper.get("/devices")
    for path in ("/settings/traffic", "/settings/l2tp/key", "/services/restart", "/users", "/users/admin/delete"):
        assert helper.post(path, mode="full").status_code == 403, path
    assert helper.client.get("/welcome", base_url=helper.base).status_code == 302       # the setup is over


def test_users_do_not_decide_where_traffic_goes(admin, helper, app):
    engine = app.engine
    engine.settings_update(mode="split")
    engine.device_add("depot", kind="site", lan="192.168.50.0/24")
    engine.device_add("tablet")
    helper.get("/devices")
    assert "tablet" in helper.text and "depot" not in helper.text and "site-to-site router" not in helper.text
    assert helper.post("/devices", name="evil", kind="site", lan="192.168.66.0/24").status_code == 403
    for path in ("", "/files/script"):
        assert helper.get("/devices/depot" + path).status_code == 403
    for action in ("lan", "note", "password", "disable", "enable", "delete", "link"):
        assert helper.post("/devices/depot/" + action, lan="192.168.66.0/24").status_code == 403, action
    helper.get("/devices/tablet")
    assert "Only the VPN itself" in helper.text and 'name="mode"' not in helper.text
    assert helper.post("/devices/tablet/mode", mode="full").status_code == 403
    engine.swan.connected = [{"id": str(i), "kind": kind, "device": name, "address": "", "remote": "198.51.100.1", "seconds": 5, "cipher": "", "rx": 0, "tx": 0}
                             for i, (kind, name) in enumerate((("site", "depot"), ("ikev2", "tablet")))]
    assert helper.post("/sessions/disconnect", id="0", kind="site").status_code == 403
    helper.get("/devices/tablet")
    helper.post("/sessions/disconnect", id="0", kind="ikev2", back="device")            # nor under a false name
    assert engine.swan.terminated == []
    helper.post("/sessions/disconnect", id="1", kind="ikev2", back="device")
    assert engine.swan.terminated == ["1"] and engine.device_get("depot")["lan"] == ["192.168.50.0/24"]
    admin.get("/devices")
    assert "depot" in admin.text and "A site-to-site router" in admin.text


def test_users_before_the_setup(app, new_browser):
    app.accounts.update("helper", password="another long one", create=True)
    browser = new_browser()
    assert browser.login("helper", "another long one").status_code == 403
    assert "administrator has to finish the setup" in browser.text


def test_a_new_password_ends_sessions(admin, helper):
    admin.post("/users/helper", role="user", password="yet another one", again="yet another one")
    assert 'id="password"' in helper.get("/devices").get_data(as_text=True)


def test_the_last_administrator_stays(admin, helper):
    assert admin.post("/users/admin/delete").status_code == 400
    assert admin.post("/users/admin", role="user").status_code == 400
    admin.get("/users")
    admin.post("/users/helper", role="admin")
    admin.post("/users/helper/delete")
    assert "was deleted" in admin.text


def test_two_administrators_who_remove_each_other(app):
    """Both have seen a page that said there were two."""
    app.accounts.update("second", password="another long one", role="admin", create=True)
    app.accounts.delete("admin")
    for change in (lambda: app.accounts.delete("second"), lambda: app.accounts.update("second", role="user")):
        with pytest.raises(ValueError):
            change()
    assert app.accounts.admins() == ["second"]


def test_own_password(admin):
    admin.get("/account")
    admin.post("/account", what="password", current="wrong", password="x" * 12, again="x" * 12)
    assert "current password is wrong" in admin.text
    admin.post("/account", what="password", current=PASSWORD, password="short", again="short")
    assert "at least 10 characters" in admin.text
    admin.post("/account", what="password", current=PASSWORD, password="x" * 12, again="x" * 12)
    assert "Log in with the new one" in admin.text
    admin.login(password="x" * 12)
    assert "Overview" in admin.text


# ------------------------------------------------------------------ settings and logs
def test_settings(admin, app):
    admin.post("/settings/traffic", mode="full", networks="192.168.1.0/24", dns="192.168.1.1", isolate="on")
    assert app.engine.info()["networks"] == ["192.168.1.0/24"] and app.engine.info()["isolate"]
    admin.post("/settings/server", host="new.example.com", vpn_name="Acme VPN")
    assert "still have the old address" in admin.text
    admin.post("/settings/l2tp")
    assert "is switched off" not in admin.text and not app.engine.info()["l2tp"]["enabled"]
    assert "Pre-shared key" not in admin.text
    admin.post("/settings/l2tp", enabled="on")
    admin.post("/services/restart", name="strongswan")
    assert app.engine.processes["strongswan"].restarts == 1
    app.engine.log.write("strongswan", "<script>alert(1)</script>")
    admin.get("/logs?lines=100&source=strongswan")
    assert "&lt;script&gt;" in admin.text and "<script>alert" not in admin.text


def test_l2tp_that_cannot_work_is_not_offered(admin, app):
    admin.post("/devices", name="router", kind="client")
    assert 'id="on-l2tp"' in admin.text
    app.engine.ppp_problem = "the kernel module l2tp_ppp is missing"
    admin.get("/devices/router")
    assert 'id="on-l2tp"' not in admin.text and "Pre-shared key" not in admin.text
    admin.get("/settings")
    assert "Not available on this machine" in admin.text and "l2tp_ppp" in admin.text


def test_saved_although_strongswan_is_down(admin, app):
    def down(**configuration):
        raise ConnectionRefusedError
    app.engine.swan.sync = down
    admin.post("/devices", name="laptop", kind="client")
    assert "alert-warning" in admin.text and "Saved, but strongSwan" in admin.text and "alert-danger" not in admin.text
    assert "laptop" in admin.get("/devices").get_data(as_text=True)


def test_agent_errors_are_shown_not_thrown(admin, app):
    from ipsecui.rpc import ApiError

    def down(cmd, **args):
        raise ApiError("agent_down", detail="refused")
    app.agent.call = down
    resp = admin.get("/devices")
    assert resp.status_code == 502 and "not answering" in admin.text


# ------------------------------------------------------------------ languages
def test_language(app, new_browser):
    browser = new_browser()
    assert "Log in" in browser.get("/login").get_data(as_text=True)
    for header in ("zh-CN,zh;q=0.9,en;q=0.8", "zh-Hant-TW", "de;q=0.9,zh;q=0.5"):
        assert "登录" in browser.get("/login", headers={"Accept-Language": header}).get_data(as_text=True), header
    assert "Log in" in browser.get("/login", headers={"Accept-Language": "de,fr;q=0.8"}).get_data(as_text=True)
    browser.get("/language/zh_CN?next=/login")
    assert 'lang="zh-CN"' in browser.get("/login", headers={"Accept-Language": "en"}).get_data(as_text=True)
    assert browser.get("/language/tlh").status_code == 404


def test_the_language_is_remembered(new_browser):
    browser = new_browser()
    resp = browser.client.get("/language/zh_CN?next=/login", base_url="https://vpn.example.com")
    assert "Secure" in resp.headers["Set-Cookie"] and "HttpOnly" in resp.headers["Set-Cookie"]
    assert "登录" in browser.get("/login").get_data(as_text=True)


def test_all_pages_in_every_language(admin, app):
    from ipsecui.web.i18n import LANGUAGES
    app.engine.device_add("laptop")
    app.engine.device_add("depot", kind="site", lan="192.168.50.0/24")
    for language in LANGUAGES:
        admin.get("/language/%s?next=/" % language)
        for path in ("/", "/devices", "/devices/laptop", "/devices/depot", "/settings", "/users", "/users/admin", "/logs", "/account", "/nowhere"):
            assert admin.get(path).status_code == (404 if path == "/nowhere" else 200), (language, path)
            assert "%(" not in admin.text, (language, path)

import os
import pathlib
import sys
import tempfile

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
os.environ["IPSECUI_PANEL_DATA"] = tempfile.mkdtemp(prefix="ipsecui-test-")      # read at import time

from fakes import DirectAgent, make_engine                          # noqa: E402

PASSWORD = "a long enough password"


@pytest.fixture
def engine(tmp_path):
    """A server that has not been set up yet."""
    return make_engine(tmp_path)


@pytest.fixture
def server(engine):
    """A server with a host name and nothing else."""
    engine.settings_update(host="vpn.example.com")
    return engine


@pytest.fixture
def app(engine, tmp_path, monkeypatch):
    from ipsecui.web import accounts, app as app_module, auth
    panel = tmp_path / "panel"
    panel.mkdir()
    monkeypatch.setattr(accounts, "DATA_DIR", str(panel))
    monkeypatch.setenv("ADMIN_PASSWORD", PASSWORD)
    monkeypatch.setattr(auth, "throttle", auth._Throttle())
    app = app_module.create_app(DirectAgent(engine))
    app.engine = engine
    return app


class Browser:
    """Flask's test client with a memory for the form token."""

    def __init__(self, app, base="https://vpn.example.com"):
        self.base = base
        self.client = app.test_client()
        self.text = ""

    def _seen(self, resp):
        import re
        self.text = resp.get_data(as_text=True)
        found = re.search(r'name="csrf" value="([^"]+)"', self.text)
        if found:
            self.token = found.group(1)
        return resp

    def get(self, path, **kwargs):
        return self._seen(self.client.get(path, base_url=self.base, follow_redirects=True, **kwargs))

    def post(self, path, **form):
        return self._seen(self.client.post(path, base_url=self.base, follow_redirects=True,
                                           data=dict({"csrf": getattr(self, "token", "")}, **form)))

    def login(self, name="admin", password=PASSWORD):
        self.get("/login")
        return self.post("/login", username=name, password=password)


@pytest.fixture
def anonymous(app):
    return Browser(app)


@pytest.fixture
def admin(app):
    """An administrator on a server that is set up."""
    app.engine.settings_update(host="vpn.example.com")
    browser = Browser(app)
    browser.login()
    return browser


@pytest.fixture
def new_browser(app):
    return lambda *args: Browser(app, *args)

"""The real nginx with our configuration, in front of a stand-in for the panel."""
import http.server
import os
import shutil
import socket
import socketserver
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request

import pytest

from ipsecui.agent import frontend

pytestmark = pytest.mark.skipif(not shutil.which("nginx"), reason="needs nginx")


class Echo(http.server.BaseHTTPRequestHandler):
    """Answers with the headers the panel relies on."""

    def do_GET(self):
        body = "|".join(self.headers.get(h, "") for h in ("X-Forwarded-For", "X-Forwarded-Proto", "Host")).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def address_string(self):
        return "unix"

    def log_message(self, *args):
        pass


@pytest.fixture
def start(engine, tmp_path, monkeypatch):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    monkeypatch.setattr(frontend, "PORT", port)
    running = []

    def _start(**options):
        front = frontend.Frontend(str(tmp_path / "run"), engine.pki, engine.log, os.getuid(), os.getgid(),
                                  gateway="127.0.0.2", **options)
        front.write()
        _start.front = front
        backend = socketserver.ThreadingUnixStreamServer(front.run + "/app.sock", Echo)
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        nginx = subprocess.Popen(front.nginx.argv + (["-g", "user root;"] if os.getuid() == 0 else []))
        running.append((nginx, backend))
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        return port

    yield _start
    for nginx, backend in running:
        nginx.terminate()
        nginx.wait(5)
        backend.shutdown()


def fetch(url, forwarded=None):
    context = ssl._create_unverified_context()
    request = urllib.request.Request(url, headers={"X-Forwarded-For": forwarded} if forwarded else {})
    with urllib.request.urlopen(request, context=context, timeout=5) as resp:
        return resp.read().decode()


def test_visitors_cannot_choose_their_address(start):
    port = start()
    assert fetch("https://127.0.0.1:%d/" % port, "192.0.2.99") == "127.0.0.1|https|127.0.0.1:%d" % port


def test_plain_http_is_redirected(start):
    port = start()
    request = urllib.request.Request("http://127.0.0.1:%d/devices" % port)

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None
    with pytest.raises(urllib.error.HTTPError) as caught:
        urllib.request.build_opener(NoRedirect).open(request, timeout=5)
    assert caught.value.code == 308 and caught.value.headers["Location"] == "https://127.0.0.1:%d/devices" % port


@pytest.mark.parametrize("behind_proxy", [False, True])
def test_whether_the_panel_can_be_opened(start, behind_proxy):
    start(behind_proxy=behind_proxy)
    assert start.front.answers()
    os.unlink(start.front.run + "/app.sock")                # nginx is there, the panel behind it is not
    assert not start.front.answers(timeout=0)


def test_a_panel_that_is_not_there_at_all(engine, tmp_path):
    front = frontend.Frontend(str(tmp_path / "run"), engine.pki, engine.log, os.getuid(), os.getgid(), gateway="127.0.0.3")
    assert not front.answers(timeout=0.3)


def test_a_reverse_proxy_tells_the_address(start):
    port = start(behind_proxy=True)
    # what the visitor made up comes first, what the proxy saw comes last
    assert fetch("http://127.0.0.1:%d/" % port, "192.0.2.99, 198.51.100.7").startswith("198.51.100.7|https|")


def test_inside_the_vpn_it_is_https_even_behind_a_proxy(start):
    port = start(behind_proxy=True)
    assert fetch("https://127.0.0.2:%d/" % port, "192.0.2.99").startswith("127.0.0.1|https|")

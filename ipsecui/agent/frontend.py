"""The panel's processes: nginx (TLS, static files, slow clients) in front of gunicorn (Flask).

Both run as the unprivileged user; the port is above 1024 on purpose.
"""
import http.client
import os
import ssl
import threading
import time

from .store import write_private
from .supervisor import Process

PORT = 9500
APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_NGINX = """\
# Written by the agent at every start.
worker_processes 1;
daemon off;
pid %(run)s/nginx.pid;
error_log stderr warn;
events { worker_connections 512; }
http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    access_log off;
    server_tokens off;
    sendfile on;
    keepalive_timeout 30s;
    client_max_body_size 64k;
    client_body_temp_path %(run)s/body;
    proxy_temp_path %(run)s/proxy;
    fastcgi_temp_path %(run)s/unused; uwsgi_temp_path %(run)s/unused; scgi_temp_path %(run)s/unused;
    gzip on;
    gzip_vary on;
    gzip_types text/css text/javascript application/javascript image/svg+xml;
    limit_req_zone $binary_remote_addr zone=auth:1m rate=30r/m;
    limit_req_status 429;
%(servers)s
}
"""

_SERVER = """
    server {
%(listen)s
        location /static/ {
            alias %(static)s/;
            expires 30d;
            add_header X-Content-Type-Options nosniff;
        }
        location = /login { limit_req zone=auth burst=20 nodelay; include %(etc)s/proxy.conf; }
        location / { include %(etc)s/proxy.conf; }
    }"""

_TLS = """\
        listen %(address)s%(port)d ssl;
        http2 on;
        ssl_certificate %(etc)s/panel.crt;
        ssl_certificate_key %(etc)s/panel.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_session_cache shared:tls:1m;
        # http:// typed by habit: same address, but encrypted
        error_page 497 =308 https://$http_host$request_uri;
"""

# Another reverse proxy does TLS and tells us who the visitor is. Only private addresses are
# believed: nobody on the internet can claim to be someone else, even if the port is left open.
_PLAIN = """\
        listen %(port)d;
        set_real_ip_from 10.0.0.0/8;
        set_real_ip_from 172.16.0.0/12;
        set_real_ip_from 192.168.0.0/16;
        set_real_ip_from 127.0.0.0/8;
        set_real_ip_from fc00::/7;
        set_real_ip_from ::1;
        real_ip_header X-Forwarded-For;
"""

_PROXY = """\
proxy_pass http://unix:%(run)s/app.sock;
proxy_set_header Host $http_host;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Forwarded-Proto https;
proxy_read_timeout 120s;
"""


class Frontend:
    def __init__(self, run_dir, pki, log, uid, gid, *, gateway="", behind_proxy=False, certificate=None, env=None):
        """`gateway`: the server's address inside the VPN, where the panel speaks https even behind
        a proxy. `certificate`: (crt, key) files supplied by the administrator, instead of our own.
        `env`: more environment variables for the panel."""
        # What nginx reads belongs to root, so that whoever takes over the panel cannot touch it, nor
        # trick the agent with links. What nginx and the panel write is in a directory of their own.
        self.etc, self.run = os.path.join(run_dir, "nginx"), os.path.join(run_dir, "web")
        for path, mode, owner in ((self.etc, 0o750, -1), (self.run, 0o700, uid)):
            os.makedirs(path, exist_ok=True)
            os.chown(path, owner, gid)
            os.chmod(path, mode)
        self.pki = pki
        self.log = log
        self.gid = gid
        self.gateway = gateway
        self.behind_proxy = behind_proxy
        self.certificate = certificate
        self.lock = threading.Lock()            # two threads look after the certificate
        app = ["gunicorn", "--worker-class", "gthread", "--workers", "1", "--threads", "8", "--timeout", "120",
               "--worker-tmp-dir", self.run, "--bind", "unix:%s/app.sock" % self.run, "--umask", "0077",
               "--log-level", "warning", "ipsecui.web.app:create_app()"]
        self.app = Process("panel", app, log, user=uid, group=gid, env={"HOME": self.run, **(env or {})})
        self.nginx = Process("nginx", ["nginx", "-e", "stderr", "-c", self.etc + "/nginx.conf"], log,
                             user=uid, group=gid)

    def _certificate_files(self):
        if self.certificate:
            return self.certificate
        return self.pki.path("panel.crt"), self.pki.path("panel.key")

    def write(self):
        values = {"etc": self.etc, "run": self.run, "port": PORT, "static": os.path.join(APP_DIR, "web", "static")}
        listeners = [_TLS % dict(values, address="")]
        if self.behind_proxy:
            listeners = [_PLAIN % values, _TLS % dict(values, address=self.gateway + ":")]
        servers = "\n".join(_SERVER % dict(values, listen=listen) for listen in listeners)
        write_private(self.etc + "/nginx.conf", _NGINX % dict(values, servers=servers), self.gid)
        write_private(self.etc + "/proxy.conf", _PROXY % values, self.gid)
        self.copy_certificate()

    def copy_certificate(self):
        """nginx cannot read the original files -> True if they changed."""
        changed = False
        for source, name in zip(self._certificate_files(), ("panel.crt", "panel.key")):
            with open(source, "rb") as fh:
                data = fh.read()
            target = os.path.join(self.etc, name)
            try:
                with open(target, "rb") as fh:
                    if fh.read() == data:
                        continue
            except FileNotFoundError:
                pass
            write_private(target, data, self.gid)
            changed = True
        return changed

    def answers(self, timeout=3):
        """Whether the panel can be opened, waiting a little if it is just starting."""
        deadline = time.monotonic() + timeout
        context = ssl._create_unverified_context()          # noqa: S323 (we are talking to ourselves)
        while True:
            conn = http.client.HTTPSConnection(self.gateway, PORT, timeout=2, context=context)
            try:
                conn.request("GET", "/")
                if conn.getresponse().status < 500:         # nginx says 502 as long as Flask is not there
                    return True
            except (OSError, http.client.HTTPException):
                pass
            finally:
                conn.close()
            if time.monotonic() > deadline:
                return False
            time.sleep(0.2)

    def refresh_certificate(self):
        """Called when our own certificate was renewed, and now and then for a supplied one."""
        try:
            with self.lock:
                changed = self.copy_certificate()
            if changed and self.nginx.running:
                self.log.write("agent", "new certificate for the panel")
                self.nginx.reload()         # open requests finish on the old one
        except OSError as exc:
            self.log.write("agent", "panel certificate: %s" % exc)

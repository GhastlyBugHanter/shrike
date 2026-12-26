"""The PoC server: attacker pages for your own tests, on 127.0.0.1 only.

The same server answers as http://127.0.0.1:PORT and as http://localhost:PORT. Those are two different origins
and two different sites in the browser, so one can act as the "attacker" and the other as a stand-in
merchant or victim page. Pages only act when you click (except catch.html, which just logs, and csrf.html
with auto=1). Everything the pages log lands in Shrike's database."""
import json
import os
import re
import sqlite3
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..radar.service import SHARED

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pages")
USER = os.path.join(SHARED, "poc")
PORT = 9899
TEMPLATES = {"opener.html": "Opener + postMessage", "frame.html": "Frame + postMessage", "catch.html": "Catcher",
             "csrf.html": "CSRF form"}
TYPES = {".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".json": "application/json; charset=utf-8", ".txt": "text/plain; charset=utf-8", ".svg": "image/svg+xml"}
SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.(html|js|css|json|txt|svg)$")
SCHEMA = "CREATE TABLE IF NOT EXISTS poc_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, origin TEXT, page TEXT, kind TEXT, data TEXT)"
STATE = {"on": False, "port": PORT, "error": ""}


def bases(port=None):
    p = port or STATE["port"]
    return ["http://127.0.0.1:%d" % p, "http://localhost:%d" % p]


# ---- storage -----------------------------------------------------------------------
def _db(path):
    db = sqlite3.connect(path, timeout=20)
    db.row_factory = sqlite3.Row
    db.execute(SCHEMA)
    return db


def log_rows(path, since=0):
    db = _db(path)
    try:
        return [dict(r) for r in db.execute("SELECT * FROM poc_log WHERE id>? ORDER BY id DESC LIMIT 500", (since,))]
    finally:
        db.close()


def clear_log(path):
    db = _db(path)
    try:
        db.execute("DELETE FROM poc_log")
        db.commit()
    finally:
        db.close()


def files():
    os.makedirs(USER, exist_ok=True)
    return sorted(f for f in os.listdir(USER) if SAFE.match(f))


def read_file(name):
    if not SAFE.match(name or ""):
        raise ValueError("The file name may only contain a-z, 0-9, . _ - and must end in .html, .js, .css, .json, .txt or .svg.")
    path = os.path.join(USER, name)
    if not os.path.isfile(path):
        return ""
    with open(path, encoding="utf-8") as f:
        return f.read()


def write_file(name, text):
    read_file(name)              # validates the name
    os.makedirs(USER, exist_ok=True)
    if len(text.encode("utf-8")) > 2_000_000:
        raise ValueError("The file is too large (at most 2 MB).")
    with open(os.path.join(USER, name), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def delete_file(name):
    read_file(name)
    p = os.path.join(USER, name)
    if os.path.isfile(p):
        os.remove(p)


STARTER = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>My PoC</title>
<link rel="stylesheet" href="/poc.css"><script src="/_log.js"></script></head><body>
<h1>My PoC</h1>
<p class="note">bk.log(name, data) writes to the log in Shrike. bk.q("x") reads ?x= from the address.</p>
<pre id="log"></pre>
<script>
bk.log("loaded", location.href);
</script></body></html>
"""


# ---- the server ----------------------------------------------------------------------
def make_handler(db_path, port, allow=None):
    """allow(host): may a page on this host write to the log? Used for the hosts you test, where a proof may run."""
    allowed = {"127.0.0.1:%d" % port, "localhost:%d" % port}

    class Handler(BaseHTTPRequestHandler):
        server_version = "shrike-poc"

        def log_message(self, *a):
            pass

        def _send(self, code, body=b"", ctype="text/plain; charset=utf-8", extra=()):
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _ok_host(self):
            return (self.headers.get("Host") or "").lower() in allowed     # refuses DNS-rebinding tricks

        def _writer(self):
            """The page's origin if it may write to the log: the PoC pages, and pages on hosts you test. '' for all others."""
            origin = self.headers.get("Origin") or ""
            if origin in {"http://" + h for h in allowed}:
                return origin
            host = urllib.parse.urlsplit(origin).hostname or ""
            return origin if origin.startswith(("https://", "http://")) and host and allow and allow(host) else ""

        def do_OPTIONS(self):
            who = self._writer() if self._ok_host() else ""
            self._send(204 if who else 403, extra=[("Access-Control-Allow-Origin", who), ("Vary", "Origin"), ("Access-Control-Allow-Methods", "POST"),
                                                   ("Access-Control-Allow-Headers", "Content-Type")] if who else ())

        def do_POST(self):
            if not self._ok_host() or urllib.parse.urlsplit(self.path).path != "/log":
                return self._send(404, "not found")
            try:
                n = max(0, min(int(self.headers.get("Content-Length") or 0), 512 * 1024))
            except ValueError:
                n = 0
            raw, origin = self.rfile.read(n).decode("utf-8", "replace"), self._writer()      # read first: Windows cuts the answer off if anything is left
            if not origin:
                return self._send(403, "This page may not write to the log.")
            try:
                d = json.loads(raw)
                if not isinstance(d, dict):
                    raise ValueError
            except ValueError:
                d = {"kind": "raw", "data": raw}
            db = _db(db_path)
            try:
                db.execute("INSERT INTO poc_log(ts,origin,page,kind,data) VALUES(?,?,?,?,?)",
                           (time.time(), origin[:200], str(d.get("page") or "")[:500], str(d.get("kind") or "")[:200],
                            json.dumps(d.get("data"), ensure_ascii=False)[:20000]))
                db.execute("DELETE FROM poc_log WHERE id <= (SELECT MAX(id) FROM poc_log) - 5000")
                db.commit()
            finally:
                db.close()
            self._send(204, extra=[("Access-Control-Allow-Origin", origin), ("Vary", "Origin")])

        def do_GET(self):
            if not self._ok_host():
                return self._send(403, "Shrike PoC server: only 127.0.0.1 and localhost")
            u = urllib.parse.urlsplit(self.path)
            path = u.path
            if path in ("/", "/index.html"):
                links = "".join('<li><a href="/%s">%s</a></li>' % (k, v) for k, v in TEMPLATES.items())
                links += "".join('<li><a href="/u/%s">%s</a> (yours)</li>' % (f, f) for f in files())
                return self._send(200, '<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/poc.css">'
                                       '<h1>Shrike PoC server</h1><ul>%s</ul>' % links, TYPES[".html"])
            if path == "/r":                                   # plain redirect, for redirect chains
                to = urllib.parse.parse_qs(u.query).get("to", [""])[0]
                if not re.fullmatch(r"https?://[!-~]+", to):
                    return self._send(400, "to= must be an http(s) address, with spaces and special letters percent-encoded")
                return self._send(302, "", extra=[("Location", to)])
            if path.startswith("/u/"):
                name = path[3:]
                if not SAFE.match(name) or not os.path.isfile(os.path.join(USER, name)):
                    return self._send(404, "not found")
                with open(os.path.join(USER, name), "rb") as f:
                    return self._send(200, f.read(), TYPES[os.path.splitext(name)[1]])
            name = path.lstrip("/")
            if re.fullmatch(r"[A-Za-z0-9_]+\.(html|js|css)", name) and os.path.isfile(os.path.join(HERE, name)):
                with open(os.path.join(HERE, name), "rb") as f:
                    return self._send(200, f.read(), TYPES[os.path.splitext(name)[1]])
            return self._send(404, "not found")

    return Handler


def start(db_path, port=PORT, allow=None):
    STATE["port"] = port
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(db_path, port, allow))
        srv.daemon_threads = True
    except OSError as e:
        STATE.update(on=False, error="Port %d is taken (%s). Change port under [poc] in config.ini." % (port, e))
        return None
    _db(db_path).close()
    STATE.update(on=True, error="")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

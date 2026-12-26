"""Callback catcher for blind SSRF and similar: your own listener, reachable from the internet through a free
Cloudflare quick tunnel (cloudflared, no account). The tunnel only carries traffic; the listener is yours.

The listener answers on 127.0.0.1 only and the tunnel forwards to it. It logs every request (method, path,
headers, body, the caller's address from Cloudflare's header) and answers "ok", or redirects /c/<token>/r?to=... .
Also: /c/<token>/rp/<base64url of an http(s) URL>[/anything] redirects (302) without a query string, and a
token can have its own response (status, content type, body; "{self}" in the body becomes the full public URL
of the request, handy for documents that must name their own address).
It can reach nothing else in Shrike. Each probe should use its own token path (/c/<token>) so a hit shows
which test caused it. Catches HTTP(S) only: pure DNS lookups are not seen through this tunnel."""
import base64
import json
import os
import re
import secrets
import sqlite3
import subprocess
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..radar.service import ROOT

PORT = 9898
TOOLS = os.path.join(ROOT, "tools")
SCHEMA = """
CREATE TABLE IF NOT EXISTS cb_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, token TEXT, method TEXT, path TEXT,
  ip TEXT, headers TEXT, body BLOB, len INT);
CREATE TABLE IF NOT EXISTS cb_tokens(token TEXT PRIMARY KEY, label TEXT, created REAL);
CREATE TABLE IF NOT EXISTS cb_responses(token TEXT PRIMARY KEY, status INT, ctype TEXT, body TEXT);
"""
STATE = {"listener": False, "port": PORT, "tunnel": False, "url": "", "error": "", "proc": None, "log": []}
_notify, _told = [None], {}
WEB = re.compile(r"https?://[!-~]+")          # an address without spaces, line breaks or other signs that could start a header of their own
MAX_HITS, MAX_STRANGERS, MAX_BODY, MAX_HEADERS = 3000, 500, 16384, 8192      # strangers: no address of yours. About 80 MB at most


def _db(path):
    db = sqlite3.connect(path, timeout=20)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    return db


def find_cloudflared(cfg=None):
    custom = cfg.get("callback", "cloudflared", fallback="").strip() if cfg is not None else ""
    for p in ([custom] if custom else []) + [os.path.join(TOOLS, "cloudflared.exe"), os.path.join(TOOLS, "cloudflared")]:
        if p and os.path.isfile(p):
            return p
    return None


def _headers(items, limit):
    """The headers as JSON, whole ones only, up to the limit."""
    out, size = [], 0
    for k, v in items:
        size += len(k) + len(v) + 8
        if size > limit:
            out.append(["(more)", "left out"])
            break
        out.append([k, v])
    return json.dumps(out)


# ---- listener ---------------------------------------------------------------------------
def make_handler(db_path):
    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version, timeout = "ok", "", 30          # strangers reach this one

        def log_message(self, *a):
            pass

        def _handle(self):
            u = urllib.parse.urlsplit(self.path)
            try:      # the caller is anyone on the internet, so the header can hold anything
                n = max(0, min(int(self.headers.get("Content-Length") or 0), 256 * 1024))
            except ValueError:
                n = 0
            body = self.rfile.read(n) if n else b""
            m = re.match(r"^/c/([A-Za-z0-9_-]{4,40})", u.path)
            token = m.group(1) if m else ""
            ip = self.headers.get("CF-Connecting-IP") or self.client_address[0]
            db = _db(db_path)
            try:
                label = db.execute("SELECT label FROM cb_tokens WHERE token=?", (token,)).fetchone() if token else None
                known = bool(label)
                db.execute("INSERT INTO cb_log(ts,token,method,path,ip,headers,body,len) VALUES(?,?,?,?,?,?,?,?)",
                           (time.time(), token if known else "", self.command[:10], self.path[:2000], ip[:100],
                            _headers(self.headers.items(), MAX_HEADERS if known else 1024), body[:MAX_BODY if known else 512], len(body)))
                db.execute("DELETE FROM cb_log WHERE token%s'' AND id NOT IN (SELECT id FROM cb_log WHERE token%s'' ORDER BY id DESC LIMIT %d)" %
                           (("<>", "<>", MAX_HITS) if known else ("=", "=", MAX_STRANGERS)))
                db.commit()
            finally:
                db.close()
            if label and _notify[0] and time.time() - _told.get(token, 0) > 20:      # a stranger cannot flood your phone
                _told[token] = time.time()
                try:
                    _notify[0]("Shrike callback", "Hit on %s (%s) from %s" % (token, label["label"], ip))
                except Exception:
                    pass
            pm = re.match(r"^/c/[A-Za-z0-9_-]{4,40}/rp/([A-Za-z0-9_-]+=*)", u.path)
            if pm and known:
                try:
                    dest = base64.urlsafe_b64decode(pm.group(1) + "=" * (-len(pm.group(1)) % 4)).decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    dest = ""
                if WEB.fullmatch(dest):
                    self.send_response(302)
                    self.send_header("Location", dest)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
            custom = None
            look = token if known else ""
            if not look and u.path == "/":
                # "/" (a tunnel or preview that always opens the root) answers like the newest token labelled "preview-root"
                rdb = _db(db_path)
                try:
                    row = rdb.execute("SELECT token FROM cb_tokens WHERE label='preview-root' ORDER BY rowid DESC LIMIT 1").fetchone()
                    look = row["token"] if row else ""
                finally:
                    rdb.close()
            if look:
                cdb = _db(db_path)
                try:
                    custom = cdb.execute("SELECT status, ctype, body FROM cb_responses WHERE token=?", (look,)).fetchone()
                finally:
                    cdb.close()
            if custom:
                me = (STATE.get("url") or "") + urllib.parse.quote(self.path, safe="/?&=%:@!$()*+,;~#[]")      # the caller chose the path: no quotes or tags
                out = (custom["body"] or "").replace("{self}", me).encode("utf-8")
                self.send_response(int(custom["status"] or 200))
                self.send_header("Content-Type", custom["ctype"] or "text/plain")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(out)
                return
            to = urllib.parse.parse_qs(u.query).get("to", [""])[0]
            if known and u.path == "/c/%s/r" % token and WEB.fullmatch(to):
                self.send_response(302)
                self.send_header("Location", to)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            out = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(out)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle

    return Handler


def start_listener(db_path, port=PORT, notify=None):
    STATE["port"], _notify[0] = port, notify
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(db_path))
        srv.daemon_threads = True
    except OSError as e:
        STATE["error"] = "Port %d is taken (%s). Change port under [callback] in config.ini." % (port, e)
        return None
    _db(db_path).close()
    STATE["listener"] = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ---- tunnel --------------------------------------------------------------------------------
def start_tunnel(cfg):
    if STATE["tunnel"]:
        return STATE["url"]
    exe = find_cloudflared(cfg)
    if not exe:
        raise RuntimeError("cloudflared is missing. Download it from Cloudflare's GitHub page, "
                           "name it cloudflared.exe and put it in %s." % TOOLS)
    if not STATE["listener"]:
        raise RuntimeError("The listener is not running: " + (STATE["error"] or "unknown error"))
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    os.makedirs(TOOLS, exist_ok=True)
    env = dict(os.environ, HOME=TOOLS, USERPROFILE=TOOLS)      # keeps cloudflared's own files here
    try:
        proc = subprocess.Popen([exe, "tunnel", "--no-autoupdate", "--url", "http://127.0.0.1:%d" % STATE["port"]],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=TOOLS, env=env, creationflags=flags)
    except OSError as e:
        raise RuntimeError("cloudflared could not be started: %s" % e)
    STATE.update(proc=proc, tunnel=True, url="", error="", log=[])

    def read():
        for raw in proc.stdout:
            line = raw.decode("utf-8", "replace").rstrip()
            STATE["log"] = (STATE["log"] + [line])[-40:]
            m = re.search(r"https://[a-z0-9-]+\.trycloudflare\.com", line)
            if m and not STATE["url"]:
                STATE["url"] = m.group(0)
        STATE.update(tunnel=False, url="", proc=None)
    threading.Thread(target=read, daemon=True).start()
    return ""


def stop_tunnel():
    p = STATE.get("proc")
    if p and p.poll() is None:
        p.terminate()
    STATE.update(tunnel=False, url="", proc=None)


# ---- tokens and log --------------------------------------------------------------------------
def new_token(db_path, label):
    tok = secrets.token_urlsafe(6).replace("-", "x").replace("_", "y")
    db = _db(db_path)
    try:
        db.execute("INSERT INTO cb_tokens(token,label,created) VALUES(?,?,?)", (tok, label.strip()[:120] or "no name", time.time()))
        db.commit()
    finally:
        db.close()
    return tok


def view(db_path):
    db = _db(db_path)
    try:
        tokens = [dict(r) for r in db.execute("SELECT t.token, t.label, t.created, (SELECT COUNT(*) FROM cb_log l WHERE l.token=t.token) hits "
                                               "FROM cb_tokens t ORDER BY t.created DESC LIMIT 200")]
        responses = {r["token"]: {"status": r["status"], "ctype": r["ctype"], "len": len(r["body"] or "")}
                     for r in db.execute("SELECT * FROM cb_responses")}
        log = []
        for r in db.execute("SELECT l.*, t.label FROM cb_log l LEFT JOIN cb_tokens t ON t.token=l.token ORDER BY l.id DESC LIMIT 300"):
            d = dict(r)
            d["headers"] = json.loads(d["headers"] or "[]")
            d["body"] = bytes(d["body"] or b"").decode("utf-8", "replace")
            log.append(d)
    finally:
        db.close()
    st = {k: v for k, v in STATE.items() if k != "proc"}
    return {"state": st, "tokens": tokens, "log": log, "responses": responses}


def clear(db_path):
    db = _db(db_path)
    try:
        db.execute("DELETE FROM cb_log")
        db.commit()
    finally:
        db.close()


def set_response(db_path, token, status=200, ctype="application/json", body=""):
    """Gives a token its own answer. An empty body removes it, so the token answers "ok" again."""
    token = str(token or "").strip()
    if not re.match(r"^[A-Za-z0-9_-]{4,40}$", token):
        raise ValueError("Unknown address code.")
    status = int(status or 200)
    if status < 100 or status > 599:
        raise ValueError("The status must be 100-599.")
    db = _db(db_path)
    try:
        if not db.execute("SELECT 1 FROM cb_tokens WHERE token=?", (token,)).fetchone():
            raise ValueError("Unknown address code.")
        if body:
            db.execute("INSERT OR REPLACE INTO cb_responses(token,status,ctype,body) VALUES(?,?,?,?)",
                       (token, status, str(ctype or "text/plain")[:100], str(body)[:65536]))
        else:
            db.execute("DELETE FROM cb_responses WHERE token=?", (token,))
        db.commit()
    finally:
        db.close()


def redirect_path(token, dest):
    """The /rp/ path for a redirect that needs no query string."""
    return "/c/%s/rp/%s" % (token, base64.urlsafe_b64encode(dest.encode("utf-8")).decode("ascii").rstrip("="))

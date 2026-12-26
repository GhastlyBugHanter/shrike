"""DOM-spion: a small recording script the proxy puts into in-scope HTML pages in the test browser.

It logs postMessage listeners (with their code and whether they seem to check the sender), every message
that arrives, and dangerous sinks (innerHTML, iframe.src, eval, navigations ...) that receive the canary
string or a javascript: URL. The script reports to a random address on the page's own host, new at every start, and the
proxy answers that address itself, so nothing about it ever reaches the target. A page that is not watched cannot find it.

It never changes a page's Content-Security-Policy. When the CSP would block the script, the page is listed
as "blocked by CSP" instead, so whatever the tool shows is how the real page behaves."""
import hashlib
import json
import os
import re
import secrets
import threading
import time

MARK = "x" + secrets.token_hex(12)
PREFIX = "/%s/" % MARK
AGENT_PATH, LOG_PATH = PREFIX + "agent.js", PREFIX + "dom"
KEEP_PATHS = 5              # addresses from earlier starts: a page still open must not send its log to the target
HERE = os.path.dirname(os.path.abspath(__file__))
MAX_EVENTS = 20000          # rows kept in dom_events; the oldest go first
MAX_POST = 512 * 1024

SCHEMA = """
CREATE TABLE IF NOT EXISTS dom_listeners(
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE, first_ts REAL, last_ts REAL, origin TEXT, page TEXT,
  how TEXT, src TEXT, len INT, native INT, origin_check INT, source_check INT, at TEXT, hits INT DEFAULT 1);
CREATE TABLE IF NOT EXISTS dom_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, origin TEXT, page TEXT, top INT, kind TEXT, canary INT,
  detail TEXT, key TEXT, hits INT DEFAULT 1);
CREATE TABLE IF NOT EXISTS dom_pages(
  page TEXT PRIMARY KEY, origin TEXT, ts REAL, status TEXT, note TEXT);
CREATE INDEX IF NOT EXISTS dom_events_key ON dom_events(key);
"""


class Settings:
    """data/domwatch.json: {"enabled": bool, "canary": str}. Off until switched on in the app."""

    def __init__(self, path):
        self.path, self.lock, self._mtime = path, threading.Lock(), None
        self.d = {"enabled": False, "canary": "bk" + secrets.token_hex(3)}
        self._load()
        self.old = [p for p in self.d.get("paths") or [] if re.fullmatch(r"/x[0-9a-f]{24}/", str(p)) and p != PREFIX][:KEEP_PATHS]
        self.d["paths"] = [PREFIX] + self.old
        self.save({})

    def _load(self):
        try:
            m = os.path.getmtime(self.path)
        except OSError:
            return
        if m == self._mtime:
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                self.d.update(json.load(f))
            self._mtime = m
        except (OSError, ValueError):
            pass

    def local(self, path):
        """True for an address of the agent's own, now or from an earlier start. Those never leave this computer."""
        return path.startswith((PREFIX, *self.old))

    def get(self):
        with self.lock:
            self._load()
            return dict(self.d)

    def save(self, data):
        with self.lock:
            if "enabled" in data:
                self.d["enabled"] = bool(data["enabled"])
            if "canary" in data:
                c = re.sub(r"[^A-Za-z0-9]", "", str(data["canary"]))[:24]
                if len(c) < 5:
                    raise ValueError("The canary must be at least 5 letters or digits.")
                self.d["canary"] = c
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.d, f, indent=2)
            os.replace(tmp, self.path)
            self._mtime = os.path.getmtime(self.path)
            return dict(self.d)


# ---- CSP -------------------------------------------------------------------------
def _directives(csp_values):
    """Every CSP header that applies, as a list of {directive: [sources]} (all of them must allow a load)."""
    out = []
    for value in csp_values:
        d = {}
        for part in value.split(";"):
            bits = part.strip().split()
            if bits and bits[0].lower() not in d:
                d[bits[0].lower()] = [b for b in bits[1:]]
        out.append(d)
    return out


def csp_check(csp_values):
    """May an external same-origin script load, and may it report back? Returns (ok, nonce, note).

    nonce: a nonce copied from the page's own policy, put on the script tag so a nonce-based CSP lets it run."""
    policies = _directives(csp_values)
    nonce, notes, ok = "", [], True
    for d in policies:
        src = d.get("script-src-elem") or d.get("script-src") or d.get("default-src")
        if src is None:
            continue
        low = [s.lower() for s in src]
        nonces = [s[7:-1] for s in src if s.lower().startswith("'nonce-") and s.endswith("'")]
        if nonces:
            if nonce and nonce != nonces[0]:
                ok = False
                notes.append("two policies with different nonces")
            nonce = nonce or nonces[0]
            continue
        if "'strict-dynamic'" in low:
            ok = False
            notes.append("strict-dynamic without a nonce")
            continue
        if not ("'self'" in low or "*" in low or "https:" in low or "http:" in low):
            ok = False
            notes.append("script-src does not allow the page's own host")
    for d in policies:
        con = d.get("connect-src") or d.get("default-src")
        if con is not None:
            low = [s.lower() for s in con]
            if not ("'self'" in low or "*" in low or "https:" in low or "http:" in low):
                notes.append("connect-src may stop the reports")
    if any("require-trusted-types-for" in d for d in policies):
        notes.append("Trusted Types are required: the innerHTML hooks only see what gets through")
    return ok, nonce, "; ".join(notes)


_HEAD = re.compile(rb"<head\b[^>]*>", re.I)
_HTML = re.compile(rb"<html\b[^>]*>", re.I)
# Each comment is taken once and never tried again in another way: a page with many of them could otherwise freeze Shrike.
_DOCTYPE = re.compile(rb"\s*+(?:(?><!--.*?-->)\s*+)*+<!doctype[^>]*+>", re.I | re.S)


def inject(body, canary, nonce=""):
    """Put the agent's script tag first in the document, so it runs before any of the page's own code."""
    attr = (' nonce="%s"' % re.sub(r'[^A-Za-z0-9+/=_-]', "", nonce)) if nonce else ""
    tag = ('<script src="%s?c=%s"%s></script>' % (AGENT_PATH, canary, attr)).encode()
    for rx in (_HEAD, _HTML, _DOCTYPE):
        m = rx.search(body, 0, 4096) if rx is not _DOCTYPE else rx.match(body, 0, 65536)
        if m:
            return body[:m.end()] + tag + body[m.end():]
    return tag + body


def agent_js(canary):
    with open(os.path.join(HERE, "agent.js"), encoding="utf-8") as f:
        return f.read().replace("__BK_CANARY__", canary).replace("__BK_MARK__", MARK).encode("utf-8")


# ---- storage (in the history database, beside the flows) ----------------------------
class DomLog:
    def __init__(self, db):
        self.db = db
        self.db.executescript(SCHEMA)

    def page_status(self, page, origin, status, note=""):
        self.db.execute("INSERT INTO dom_pages(page,origin,ts,status,note) VALUES(?,?,?,?,?) ON CONFLICT(page) DO UPDATE SET "
                        "ts=excluded.ts, status=excluded.status, note=excluded.note", (page[:2000], origin, time.time(), status, note))
        self.db.commit()

    def add(self, report):
        page, origin = str(report.get("page") or "")[:2000], str(report.get("origin") or "")[:300]
        top = 1 if report.get("top") else 0
        now = time.time()
        for ev in (report.get("events") or [])[:200]:
            if not isinstance(ev, dict):
                continue
            kind = str(ev.get("k") or "")[:20]
            if kind == "listener":
                src = str(ev.get("src") or "")
                key = hashlib.sha1((origin + "\n" + src).encode("utf-8", "replace")).hexdigest()
                cur = self.db.execute("UPDATE dom_listeners SET last_ts=?, hits=hits+1, page=? WHERE key=?", (now, page, key))
                if not cur.rowcount:
                    self.db.execute(
                        "INSERT INTO dom_listeners(key,first_ts,last_ts,origin,page,how,src,len,native,origin_check,source_check,at) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        (key, now, now, origin, page, str(ev.get("how") or "")[:60], src[:6000], int(ev.get("len") or len(src)),
                         int(bool(ev.get("native"))), int(bool(ev.get("origin_check"))), int(bool(ev.get("source_check"))),
                         str(ev.get("at") or "")[:600]))
                continue
            if kind == "loaded":
                self.page_status(page, origin, "active")
                continue
            detail = {k: v for k, v in ev.items() if k not in ("k", "ts")}
            canary = int(bool(ev.get("canary")))
            # identical messages and sink hits are counted, not stored again
            key = hashlib.sha1(json.dumps([origin, kind, detail], sort_keys=True, default=str).encode("utf-8", "replace")).hexdigest()
            cur = self.db.execute("UPDATE dom_events SET hits=hits+1, ts=? WHERE key=?", (now, key))
            if not cur.rowcount:
                self.db.execute("INSERT INTO dom_events(ts,origin,page,top,kind,canary,detail,key) VALUES(?,?,?,?,?,?,?,?)",
                                (now, origin, page, top, kind, canary, json.dumps(detail, default=str)[:20000], key))
        self.db.execute("DELETE FROM dom_events WHERE id <= (SELECT MAX(id) FROM dom_events) - ?", (MAX_EVENTS,))
        self.db.execute("DELETE FROM dom_listeners WHERE id <= (SELECT MAX(id) FROM dom_listeners) - 5000")      # a hostile page can invent them without end
        self.db.execute("DELETE FROM dom_pages WHERE rowid <= (SELECT MAX(rowid) FROM dom_pages) - 5000")
        self.db.commit()

    def view(self, origin=""):
        w, a = ("WHERE origin=?", [origin]) if origin else ("", [])
        listeners = [dict(r) for r in self.db.execute(
            "SELECT id, first_ts, last_ts, origin, page, how, src, len, native, origin_check, source_check, at, hits "
            "FROM dom_listeners %s ORDER BY origin_check, last_ts DESC LIMIT 500" % w, a)]
        events = []
        for r in self.db.execute("SELECT id, ts, origin, page, top, kind, canary, detail, hits FROM dom_events %s "
                                 "ORDER BY id DESC LIMIT 800" % w, a):
            d = dict(r)
            try:
                d["detail"] = json.loads(d["detail"])
            except ValueError:
                d["detail"] = {}
            events.append(d)
        pages = [dict(r) for r in self.db.execute("SELECT page, origin, ts, status, note FROM dom_pages %s ORDER BY ts DESC LIMIT 300" % w, a)]
        origins = [r[0] for r in self.db.execute(
            "SELECT origin FROM (SELECT origin FROM dom_listeners UNION SELECT origin FROM dom_events UNION SELECT origin FROM dom_pages) "
            "WHERE origin<>'' ORDER BY origin")]
        return {"listeners": listeners, "events": events, "pages": pages, "origins": origins}

    def clear(self):
        self.db.executescript("DELETE FROM dom_listeners; DELETE FROM dom_events; DELETE FROM dom_pages;")
        self.db.commit()

"""The Shrike app: a local dark-mode workbench in your browser.  python -m shrike

Listens on 127.0.0.1 only. Nothing here talks to a target; the radar reads platform lists."""
import argparse
import difflib
import json
import mimetypes
import os
import sys
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__, shortcut
from . import access, background, instances, jobs, keystore, net, paths
from .radar.core import export_scope
from .radar.service import DATA, DB, LOG, ROOT, ROUND, SHARED, cycle, load_config, log, notify, ntfy_topic, send
from .radar.sources import Http
from .radar.store import Store
from .radar import brief
from .proxy import service as proxy
from .proxy import history as history_mod
from .proxy.history import History
from .proxy.domwatch import DomLog
from .chat import runner as chat
from .chat import agents, connect, consent, control, tools as chat_tools
from .chat.store import ChatStore
from .poc import server as poc
from .poc import callback
from .proxy.rules import WHERE as RULE_WHERE
from .proxy import locks, scrub
from .ab import runner as ab
from .ab.accounts import Accounts, parse_headers, session_headers, wrong_program
from .ab import session as ab_session
from .fuzzer import engine as fuzz
from .insight import builds, coverage, recon, sitemap, surface
from .insight.passive import Passive
from .workspace import check as ws_check
from .workspace import export as ws_export
from .workspace.store import GENERAL, Workspace, program_key
from .repeater import sender
from .repeater import rawsend
from .repeater import h2raw
from .repeater import parallel
from .repeater import ws as wsrep
from .repeater.store import Repeater

UI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui")
PORT = instances.APP_PORT
STATE = {"running": False, "last_run": None, "next_run": None, "radar_on": True, "elsewhere": False, "last_error": ""}
WAKE = threading.Event()
CODE = os.path.dirname(os.path.abspath(__file__))


def code_stamp():
    """Newest change time among Shrike's Python files - tells a running Shrike that its code is outdated."""
    newest = 0.0
    for root, _, files in os.walk(CODE):
        for f in files:
            if f.endswith(".py"):
                try:
                    newest = max(newest, os.path.getmtime(os.path.join(root, f)))
                except OSError:
                    pass
    return newest


BOOT_STAMP = code_stamp()


class Server(ThreadingHTTPServer):
    # On Windows the default lets two Shrikes share one port, with the old one answering. Refuse instead.
    allow_reuse_address = os.name != "nt"
    daemon_threads = True

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):      # a window that closed mid-answer is not news
            super().handle_error(request, client_address)


def radar_loop(cfg):
    http = Http()
    mins = max(cfg["radar"].getfloat("interval_minutes"), 2)
    while True:
        if not instances.hold(os.path.join(SHARED, "radar.lock")):     # one session at a time runs the radar for all
            STATE["elsewhere"] = True
            WAKE.wait(30)
            WAKE.clear()
            continue
        STATE["elsewhere"] = False
        STATE["running"] = True
        try:
            with ROUND:
                store = Store(DB)
                try:
                    cycle(cfg, store, http)
                finally:
                    store.close()
            STATE["last_error"] = ""
        except Exception as e:  # keep the loop alive whatever happens
            STATE["last_error"] = str(e)
            log("error: the radar round was interrupted: %s" % e)
        STATE.update(running=False, last_run=time.time(), next_run=time.time() + mins * 60)
        WAKE.wait(mins * 60)
        WAKE.clear()


def watch_loop(cfg):
    """Looks for new code on the watched targets while Shrike is open. Several sessions share one lock."""
    time.sleep(20)
    while True:
        try:
            builds.rounds(tell=lambda t, m: send(cfg, t, m))
        except Exception as e:
            log("error: the code watching was interrupted: %s" % e)
        time.sleep(300)


def overview(cfg, store):
    plats = []
    names = [x.strip().lower() for x in cfg["radar"]["platforms"].split(",") if x.strip()]
    counts = {r["platform"]: r for r in store.db.execute(
        "SELECT platform, COUNT(*) n, SUM(open) o, SUM(open AND bounty) b FROM programs GROUP BY platform")}
    for p in names:
        st = json.loads(store.meta("status:" + p) or "{}")
        c = counts.get(p)
        plats.append({"platform": p, "source": st.get("source"), "ok": st.get("ok"), "ts": st.get("ts"),
                      "error": st.get("error", ""), "programs": c["n"] if c else 0,
                      "open": (c["o"] or 0) if c else 0, "paying": (c["b"] or 0) if c else 0})
    events = [dict(r) for r in store.db.execute(
        "SELECT e.ts, e.kind, e.platform, e.pid, e.detail, p.name, p.url, p.bounty FROM events e "
        "LEFT JOIN programs p ON p.platform=e.platform AND p.pid=e.pid ORDER BY e.ts DESC LIMIT 60")]
    return {"version": __version__, "state": STATE, "now": time.time(), "stale": code_stamp() > BOOT_STAMP + 1,
            "interval": max(cfg["radar"].getfloat("interval_minutes"), 2),
            "only_bounty": cfg["radar"].getboolean("only_bounty"), "ntfy": bool(ntfy_topic(cfg)),
            "platforms": plats, "events": events}


def programs(store, q):
    sql = ("SELECT p.platform, p.pid, p.name, p.url, p.bounty, p.open, p.first_seen, "
           "(SELECT COUNT(*) FROM scopes s WHERE s.platform=p.platform AND s.pid=p.pid) scopes "
           "FROM programs p WHERE 1=1")
    args = []
    if q.get("platform"):
        sql += " AND p.platform=?"
        args.append(q["platform"])
    if q.get("open") == "1":
        sql += " AND p.open=1"
    if q.get("bounty") == "1":
        sql += " AND p.bounty=1"
    if q.get("q"):
        like = "%" + q["q"].replace("%", "").replace("_", "") + "%"
        sql += (" AND (p.name LIKE ? OR p.pid LIKE ? OR EXISTS(SELECT 1 FROM scopes s WHERE "
                "s.platform=p.platform AND s.pid=p.pid AND s.ident LIKE ?))")
        args += [like, like, like]
    total = store.db.execute("SELECT COUNT(*) FROM (%s)" % sql, args).fetchone()[0]
    first = ""                                  # a program with the word in its name comes before one that only has it in a target
    if q.get("q"):
        first = "(p.name LIKE ?) DESC, "
        args = args + [like]
    rows = [dict(r) for r in store.db.execute(sql + " ORDER BY " + first + "p.first_seen DESC, p.name LIMIT 300", args)]
    return {"total": total, "rows": rows}


def program(store, q):
    r = store.programs(q.get("platform", "")).get(q.get("pid", ""))
    if not r:
        return None
    d = {k: r[k] for k in ("platform", "pid", "name", "url", "bounty", "open", "first_seen", "scopes_checked")}
    d["scopes"] = [{"target": i, "type": t} for i, t in store.scope_rows(r["platform"], r["pid"])]
    return d


def activate_program(platform, pid):
    """Makes a program the active one. False if the radar does not know it."""
    store = Store(DB)
    try:
        r = store.programs(platform).get(pid)
        if not r:
            return False
        was = proxy.GATE.d.get("active") or {}
        if (was.get("platform"), was.get("pid")) != (r["platform"], r["pid"]):
            proxy.GATE.update({"paused": True})      # nothing goes to a new program until you have looked it over
        proxy.GATE.activate(r["platform"], r["pid"], r["name"], r["url"], store.scope_rows(r["platform"], r["pid"]))
        return True
    finally:
        store.close()


def brief_lines(active):
    """The program's own page as Shrike holds it. A Bugcrowd page that has never been read is fetched first."""
    held = brief.lines(active)
    if not held and active and brief.bugcrowd_slug(active):
        try:
            brief.fetch_bugcrowd(active)
            held = brief.lines(active)
        except Exception:                # offline, or the page is not public: then the user answers instead
            pass
    return held


def find_programs(q):
    store = Store(DB)
    try:
        return programs(store, q)
    finally:
        store.close()


class Handler(BaseHTTPRequestHandler):
    server_version = "shrike"
    cfg = None

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if not isinstance(body, bytes):          # a page or a sentence goes out as it is, everything else as JSON
            body = (body if isinstance(body, str) and ctype.startswith("text/") else json.dumps(body, ensure_ascii=False)).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _local(self):
        # Only answer when addressed as localhost - stops other sites reaching the app by DNS tricks.
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        return host in ("127.0.0.1", "localhost")

    def _who(self):
        """window, chat, tool or '' - see access.py."""
        key, port = self.headers.get("X-Shrike-Key") or "", self.server.server_address[1]
        if access.same(key or access.cookie(self.headers.get("Cookie"), port), access.WINDOW[0]):
            return "window"
        return "chat" if access.same(key, access.CHAT[0]) else "tool" if key and access.same(key, access.tool_key()) else ""

    def _redirect(self, where, cookie=""):
        self.send_response(303)
        self.send_header("Location", where)
        if cookie:
            self.send_header("Set-Cookie", "%s=%s; HttpOnly; SameSite=Strict; Path=/" % (access.cookie_name(self.server.server_address[1]), cookie))
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()

    def _guarded(self, answer):
        """An error nobody expected becomes a message on the page, and not a page that lost contact."""
        try:
            answer()
        except (BrokenPipeError, ConnectionError):
            pass                                  # the window was closed while it waited
        except Exception as e:
            log("error: %s %s: %s: %s" % (self.command, urllib.parse.urlsplit(self.path).path, type(e).__name__, e))
            self.close_connection = True
            try:
                self._send(500, {"error": "Something went wrong in Shrike (%s: %s). Nothing else is affected." % (type(e).__name__, str(e)[:200])})
            except OSError:
                pass

    def do_GET(self):
        self._guarded(self._get)

    def do_POST(self):
        self._guarded(self._post)

    def _get(self):
        if not self._local():
            return self._send(403, {"error": "local only"})
        url = urllib.parse.urlsplit(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        who = self._who()
        if url.path == "/open":                     # the link Shrike opens its own window with. It works once
            return self._redirect("/", access.WINDOW[0]) if access.redeem(q.get("code", "")) else self._send(403, LOCKED, "text/html; charset=utf-8")
        if who != "window":
            if url.path == "/api/status" and who:   # an assistant sees which sessions there are, and no more
                return self._send(200, {"session": instances.current(), "paused": proxy.GATE.paused,
                                        "scope": (proxy.GATE.d["active"] or {}).get("name", "") if proxy.GATE.defined() else ""})
            if url.path.startswith("/api/"):
                return self._send(403, {"error": access_text()})
            if url.path in ("/", "/go", "/index.html"):
                return self._send(403, LOCKED, "text/html; charset=utf-8")
        if url.path == "/go":
            n = q.get("session", "")
            try:
                return self._redirect(access.new_link(instances.port(PORT, instances.clean(n) if n else ""), instances.clean(n) if n else ""))
            except (OSError, ValueError, KeyError):
                return self._send(502, "That session did not answer. Go back and try again.", "text/plain; charset=utf-8")
        if url.path in ("/api/map/hosts", "/api/map", "/api/passive", "/api/recon"):
            h = History(proxy.HISTORY_DB)
            try:
                if url.path == "/api/map/hosts":
                    return self._send(200, {"hosts": sitemap.hosts(h)})
                if url.path == "/api/map":
                    return self._send(200, {"host": q.get("host", ""), "endpoints": sitemap.endpoints(h, q.get("host", ""))})
                if url.path == "/api/passive":
                    p = Passive(h)
                    p._meta()
                    mine = None if q.get("all") == "1" or not proxy.GATE.defined() else proxy.GATE.in_scope
                    last = h.db.execute("SELECT value FROM passive_meta WHERE key='last'").fetchone()
                    left = h.db.execute("SELECT COUNT(*) FROM flows WHERE id>?", (int(last[0]) if last else 0,)).fetchone()[0]
                    return self._send(200, {"rows": p.list(q.get("host", ""), mine), "unread": left})
                return self._send(200, recon.analyse(h, q.get("host", ""), proxy.GATE))
            finally:
                h.close()
        if url.path == "/api/background":
            return self._send(200, {"can": background.supported(), "on": background.is_on(), "last": background.last()})
        if url.path == "/api/shortcut":
            return self._send(200, {"can": shortcut.supported(), "have": shortcut.have()})
        if url.path == "/api/watch":
            return self._send(200, {"rows": builds.view()})
        if url.path == "/api/locks":
            h = History(proxy.HISTORY_DB)
            try:
                return self._send(200, {"rows": locks.listing(h.db)})
            finally:
                h.close()
        if url.path == "/api/brief":
            return self._send(200, brief.state(proxy.GATE.d["active"] if proxy.GATE.defined() else None))
        if url.path == "/api/surface":
            return self._send(200, surface.background(lambda: History(proxy.HISTORY_DB), proxy.GATE))
        if url.path == "/api/instances":
            return self._send(200, {"current": instances.current(), "rows": instances.overview()})
        if url.path == "/api/job":
            j = jobs.get(q["id"]) if q.get("id", "").isdigit() else jobs.latest(q.get("kind", ""))
            return self._send(200, {"job": j.view() if j else None})
        if url.path == "/api/coverage":
            a = proxy.GATE.d.get("active")
            return self._send(200, coverage.view(program_key(a), a["name"] if a else ""))
        if url.path == "/api/builds":
            return self._send(200, {"rows": coverage.build_reports()})
        if url.path == "/api/builds/report":
            try:
                return self._send(200, {"name": q.get("name", ""), "text": coverage.build_report(q.get("name", ""))})
            except ValueError as e:
                return self._send(404, {"error": str(e)})
        if url.path == "/api/workspace":
            h = History(proxy.HISTORY_DB)
            try:
                ws, active = Workspace(h), proxy.GATE.d["active"] if proxy.GATE.defined() else None
                current = program_key(active)
                ws.touch(current, active["name"] if active else "General")
                page = ws.page(q.get("program") or current)
                page["current"], page["programs"] = current, ws.programs()
                return self._send(200, page)
            finally:
                h.close()
        if url.path == "/api/status":   # one small answer the whole window (and the pet) can poll
            st, h = Store(DB), History(proxy.HISTORY_DB)
            try:
                ev = st.db.execute("SELECT COUNT(*) n, MAX(ts) last FROM events").fetchone()
                flows = h.count()
            finally:
                st.close()
                h.close()
            up = proxy.STATE["on"] and not proxy.STATE["stopped"] and proxy.listening()
            return self._send(200, {
                "session": instances.current(), "strict": bool(proxy.GATE.d.get("strict")), "asks": len(proxy.GATE.d.get("ai_ask") or []), "agents": agents.waiting(), "chat_asks": len(chat.pending()), "yolo": agents.YOLO["on"], "pace_per": proxy.GATE.d.get("pace_per"),
                "waiting_writes": proxy.WRITER[0].waiting() if proxy.WRITER[0] else 0,
                "job": next((j.view(result=False) for j in sorted(jobs.JOBS.values(), key=lambda j: -j.id) if j.running), None),
                "paused": proxy.GATE.paused, "scope": (proxy.GATE.d["active"] or {}).get("name", "") if proxy.GATE.defined() else "",
                "rules_read": proxy.GATE.d["rules_read"], "stale": code_stamp() > BOOT_STAMP + 1,
                "passthrough": proxy.STATE.get("passthrough", []), "pass_note": proxy.STATE.get("pass_note", ""),
                "proxy": {"on": proxy.STATE["on"], "starting": proxy.starting(), "listening": up, "error": proxy.STATE["error"]},
                "radar": {"on": STATE["radar_on"], "running": STATE["running"], "alerts": ev["n"], "last_alert": ev["last"] or 0},
                "fuzzer": {"running": fuzz.JOB["running"], "done": fuzz.JOB["done"], "total": fuzz.JOB["total"], "error": fuzz.JOB["error"]},
                "ab": {"running": ab.JOB["running"], "done": ab.JOB["done"], "total": ab.JOB["total"], "error": ab.JOB["error"],
                       "hits": sum(1 for r in ab.JOB["rows"] if r["verdict"] == ab.HIT)},
                "flows": flows, "port": proxy.STATE["port"], "rate": proxy.GATE.d.get("rate"),
                "intercept": {"on": proxy.INTERCEPT.settings()["on"], "waiting": len(proxy.INTERCEPT.list())},
                "history_bytes": sum(os.path.getsize(f) for f in (proxy.HISTORY_DB, proxy.HISTORY_DB + "-wal") if os.path.exists(f))})
        if url.path == "/api/fuzzer/job":
            since = int(q["since"]) if q.get("since", "").isdigit() else 0
            j = {k: v for k, v in fuzz.JOB.items() if k not in ("stop", "rows")}
            j["rows"] = fuzz.JOB["rows"][since:since + 1000]
            return self._send(200, j)
        if url.path == "/api/fuzzer/wordlists":
            return self._send(200, {"folder": fuzz.WORDLISTS, "files": fuzz.wordlists()})
        if url.path.startswith("/api/ab/"):
            if url.path == "/api/ab/job":
                return self._send(200, {k: v for k, v in ab.JOB.items() if k != "stop"})
            h = History(proxy.HISTORY_DB)
            try:
                if url.path == "/api/ab/accounts":
                    return self._send(200, {"accounts": Accounts(h).all(), "program": program_key(proxy.GATE.d.get("active"))})
                if url.path == "/api/ab/from-flow":
                    f = h.get(int(q["id"])) if q.get("id", "").isdigit() else None
                    if not f:
                        return self._send(404, {"error": "That request is not in the history."})
                    return self._send(200, {"headers": session_headers(f), "host": f["host"]})
            finally:
                h.close()
            return self._send(404, {"error": "not found"})
        if url.path.startswith("/api/repeater"):
            h = History(proxy.HISTORY_DB)
            try:
                rep = Repeater(h)
                num = lambda k: int(q[k]) if q.get(k, "").isdigit() else 0
                if url.path == "/api/repeater":
                    return self._send(200, {"items": rep.items(), "burst_max": parallel.limit(proxy.GATE)})
                if url.path == "/api/repeater/item":
                    d = rep.get(num("id"))
                    return self._send(200 if d else 404, d or {"error": "Unknown request."})
                if url.path == "/api/repeater/diff":
                    d = rep.diff(num("a"), num("b"))
                    return self._send(200 if d else 404, d or {"error": "Unknown response."})
            finally:
                h.close()
            return self._send(404, {"error": "not found"})
        if url.path == "/api/intercept":
            return self._send(200, {"settings": proxy.INTERCEPT.settings(), "items": proxy.INTERCEPT.list()})
        if url.path == "/api/evidence/flow":
            h = History(proxy.HISTORY_DB)
            try:
                f = h.get(int(q["id"])) if q.get("id", "").isdigit() else None
                if not f:
                    return self._send(404, {"error": "That request is not in the history."})
                active = proxy.GATE.d["active"] if proxy.GATE.defined() else None
                text = ws_export.evidence_text("Request #%d" % f["id"], active["name"] if active else "", [f], True)
                return self._send(200, {"text": text, "name": "evidence-request-%d" % f["id"]})
            finally:
                h.close()
        if url.path == "/api/ws":
            v = wsrep.view(q.get("id", ""), int(q["since"]) if q.get("since", "").isdigit() else 0)
            return self._send(200 if v else 404, v or {"error": "No such connection."})
        if url.path == "/api/ws/from-flow":
            h = History(proxy.HISTORY_DB)
            try:
                f = h.get(int(q["id"])) if q.get("id", "").isdigit() else None
            finally:
                h.close()
            if not f or not (f["ws_count"] or f["status"] == 101):
                return self._send(404, {"error": "That request is not a WebSocket connection in the history."})
            return self._send(200, wsrep.from_flow(f))
        if url.path == "/api/rules":
            return self._send(200, {"rules": proxy.RULES.view(), "where": RULE_WHERE})
        if url.path == "/api/mcp":
            return self._send(200, connect.view())
        if url.path == "/api/callback":
            d = callback.view(proxy.HISTORY_DB)
            d["cloudflared"] = bool(callback.find_cloudflared(self.cfg))
            d["tools"] = callback.TOOLS
            if q.get("token"):
                d["log"] = [x for x in d["log"] if x["token"] == q["token"]]
            if q.get("since"):
                try:
                    d["log"] = [x for x in d["log"] if x["ts"] >= float(q["since"])]
                except ValueError:
                    return self._send(400, {"error": "bad filter"})
            return self._send(200, d)
        if url.path == "/api/poc":
            since = int(q["since"]) if q.get("since", "").isdigit() else 0
            return self._send(200, {"state": poc.STATE, "bases": poc.bases(), "templates": poc.TEMPLATES,
                                    "files": poc.files(), "log": poc.log_rows(proxy.HISTORY_DB, since)})
        if url.path == "/api/poc/file":
            try:
                return self._send(200, {"name": q.get("name", ""), "text": poc.read_file(q.get("name", ""))})
            except ValueError as e:
                return self._send(400, {"error": str(e)})
        if url.path == "/api/chat/tools":
            return self._send(200, {"tools": chat_tools.TOOLS})
        if url.path == "/api/chat":
            h = History(proxy.HISTORY_DB)
            try:
                st = ChatStore(h.db)
                conv = int(q["conv"]) if q.get("conv", "").isdigit() else 0
                since = int(q["since"]) if q.get("since", "").isdigit() else 0
                return self._send(200, {"settings": chat.settings(), "convs": st.convs(), "conv": st.conv(conv) if conv else None,
                                        "messages": st.messages(conv, since) if conv else [],
                                        "running": chat.STATE["running"], "running_conv": chat.STATE["conv"],
                                        "pending": chat.pending(), "claude": bool(chat.find_claude(self.cfg))})
            finally:
                h.close()
        if url.path == "/api/dom":
            h = History(proxy.HISTORY_DB)
            try:
                d = DomLog(h.db).view(q.get("origin", ""))
            finally:
                h.close()
            d["settings"] = proxy.DOM.get()
            return self._send(200, d)
        if url.path == "/api/scope":
            return self._send(200, dict(proxy.GATE.view(), program=program_key(proxy.GATE.d.get("active"))))
        if url.path == "/api/scope/check":
            return self._send(200, proxy.GATE.explain(q.get("url", "")))
        if url.path.startswith("/api/proxy/"):
            if url.path == "/api/proxy/status":
                return self._send(200, proxy.status(self.cfg))
            h = History(proxy.HISTORY_DB)
            try:
                if url.path == "/api/proxy/flows":
                    try:
                        top = h.db.execute("SELECT COALESCE(MAX(id),0) FROM flows").fetchone()[0]       # read first: the page asks for what is newer
                        return self._send(200, {"rows": h.list(q, budget=20), "searched_to": h.searched_to, "top": top})
                    except ValueError:
                        return self._send(400, {"error": "bad filter"})
                    except RuntimeError as e:
                        return self._send(409, {"error": str(e)})
                if url.path == "/api/proxy/outside":
                    return self._send(200, {"rows": h.list_outside(q.get("limit") or 300)})
                if url.path == "/api/proxy/flow":
                    d = h.get(int(q["id"]), full=q.get("full") == "1") if q.get("id", "").isdigit() else None
                    return self._send(200 if d else 404, d or {"error": "unknown request"})
            finally:
                h.close()
            return self._send(404, {"error": "not found"})
        if url.path.startswith("/api/"):
            store = Store(DB)
            try:
                if url.path == "/api/overview":
                    return self._send(200, overview(self.cfg, store))
                if url.path == "/api/programs":
                    return self._send(200, programs(store, q))
                if url.path == "/api/program":
                    d = program(store, q)
                    return self._send(200 if d else 404, d or {"error": "unknown program"})
                if url.path == "/api/log":
                    lines = []
                    if os.path.exists(LOG):
                        with open(LOG, encoding="utf-8", errors="replace") as f:
                            lines = f.readlines()[-120:]
                    return self._send(200, {"lines": [x.rstrip("\n") for x in lines]})
            finally:
                store.close()
            return self._send(404, {"error": "not found"})
        name = "index.html" if url.path in ("/", "") else url.path.lstrip("/")
        path = os.path.normpath(os.path.join(UI, name))
        if not path.startswith(UI + os.sep) or not os.path.isfile(path):
            return self._send(404, b"not found", "text/plain")
        with open(path, "rb") as f:
            ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
            if ctype.startswith("text/") or ctype.endswith("javascript"):
                ctype += "; charset=utf-8"
            self._send(200, f.read(), ctype)

    def _post(self):
        # The custom header cannot be sent by another website without permission, so it guards the buttons.
        if not self._local() or self.headers.get("X-Shrike") != "1":
            return self._send(403, {"error": "local only"})
        url, who = urllib.parse.urlsplit(self.path), self._who()
        if who != "window" and not (url.path == "/api/chat/tool" and who in ("chat", "tool") or url.path == "/api/agents/hello" and who == "tool" or url.path == "/api/chat/permission" and who == "chat"):
            self.rfile.read(max(0, min(int(self.headers.get("Content-Length") or 0), 1_000_000)))      # Windows cuts the answer off if anything is left
            return self._send(403, {"error": access_text()})
        if url.path == "/api/agents/hello":         # an agent's MCP server says that it is there, or that it closes
            (agents.gone if self.headers.get("X-Shrike-Bye") else agents.seen)(self.headers)
            return self._send(200, {"ok": True})
        if url.path == "/api/mcp/test":
            try:
                return self._send(200, connect.test())
            except RuntimeError as e:
                return self._send(502, {"error": str(e)})
        if url.path == "/api/shortcut":
            try:
                return self._send(200, {"can": True, "have": shortcut.make()})
            except (RuntimeError, OSError) as e:
                return self._send(409, {"error": str(e)})
        if url.path == "/api/once":
            return self._send(200, {"code": access.once()})
        q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        if url.path == "/api/run":
            if not STATE["radar_on"]:
                return self._send(409, {"error": "The radar is off in this run."})
            WAKE.set()
            return self._send(200, {"ok": True})
        if url.path == "/api/test-notis":
            try:
                ok = notify(self.cfg, "Shrike radar", "Test notice: the radar reaches your phone.")
            except Exception as e:
                return self._send(502, {"error": "The notice was not sent: %s" % e})
            return self._send(200 if ok else 409, {"ok": ok, "error": "" if ok else "No ntfy topic in config.ini."})
        try:
            n = max(0, min(int(self.headers.get("Content-Length") or 0), 8_000_000))
            data = json.loads(self.rfile.read(n).decode("utf-8") or "{}") if n else {}
            if not isinstance(data, dict):
                raise ValueError
        except ValueError:
            return self._send(400, {"error": "bad request"})
        if url.path.startswith("/api/chat/"):
            return self._chat_post(url.path, data)
        if url.path in ("/api/agents/decide", "/api/agents/yolo"):
            try:
                if url.path.endswith("yolo"):
                    agents.yolo(data.get("on") is True, data.get("word"))
                    proxy.GATE.ai_note("You turned YOLO mode %s." % ("on" if data.get("on") is True else "off"))
                else:
                    agents.decide(data.get("name"), str(data.get("may") or ""))
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            return self._send(200, connect.view())
        if url.path == "/api/evidence/png":
            import base64
            import re as _re
            name = _re.sub(r"[^A-Za-z0-9._-]+", "-", str(data.get("name") or "evidence"))[:80].strip("-.") or "evidence"
            pages = data.get("pages") or []
            if not isinstance(pages, list) or not pages or len(pages) > 40:
                return self._send(400, {"error": "No images to save."})
            folder = os.path.join(ROOT, "reports")
            os.makedirs(folder, exist_ok=True)
            stamp, paths = time.strftime("%Y%m%d-%H%M%S"), []
            for i, page in enumerate(pages, 1):
                try:
                    raw = base64.b64decode(str(page).split(",", 1)[-1], validate=True)
                except ValueError:
                    return self._send(400, {"error": "The image could not be read."})
                if not raw.startswith(b"\x89PNG") or len(raw) > 20_000_000:
                    return self._send(400, {"error": "Only PNG images under 20 MB."})
                path = os.path.join(folder, "%s-%s%s.png" % (name, stamp, "-%d" % i if len(pages) > 1 else ""))
                with open(path, "wb") as f:
                    f.write(raw)
                paths.append(path)
            return self._send(200, {"paths": paths})
        if url.path == "/api/background":
            try:
                return self._send(200, {"can": True, "on": background.turn(data.get("on") is True), "last": background.last()})
            except (RuntimeError, OSError, ValueError) as e:
                return self._send(409, {"error": str(e)})
        if url.path.startswith("/api/watch/"):
            try:
                if url.path == "/api/watch/add":
                    lines = lambda k: [x.strip() for x in str(data.get(k) or "").splitlines() if x.strip()]
                    builds.add(proxy.GATE, proxy.STATE["marker"], lines("pages"), lines("hosts"), data.get("hours") or 2)
                elif url.path == "/api/watch/switch":
                    builds.switch(str(data.get("name") or ""), data.get("on") is True)
                elif url.path == "/api/watch/look":
                    name = str(data.get("name") or "")
                    job = jobs.start("watch", lambda j: {"seen": builds.rounds(only=name, tell=lambda t, m: send(self.cfg, t, m), stop=lambda: j.stop)})
                    return self._send(202, {"job": job.view()})
                else:
                    return self._send(404, {"error": "not found"})
                return self._send(200, {"rows": builds.view()})
            except (ValueError, RuntimeError) as e:
                return self._send(400, {"error": str(e)})
        if url.path in ("/api/locks/add", "/api/locks/remove"):
            h = History(proxy.HISTORY_DB)
            try:
                if url.path.endswith("remove"):
                    if data.get("confirm") != "UNLOCK":
                        raise ValueError("Write UNLOCK to confirm.")
                    locks.remove(h.db, str(data.get("name") or ""))
                elif data.get("host") == "@scope":
                    g = proxy.GATE
                    if not g.defined():
                        raise ValueError("No program is chosen.")
                    seen = [r[0] for r in h.db.execute("SELECT DISTINCT host FROM flows") if g.in_scope(r[0])]
                    a = g.d.get("active")
                    locks.add(h.db, data.get("name"), seen + g.patterns(), [program_key(a)] if a else [])
                else:
                    locks.add(h.db, data.get("name"), [str(data.get("host") or "")])
                return self._send(200, {"rows": locks.listing(h.db)})
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            finally:
                h.close()
        if url.path == "/api/history/scrub":
            return self._scrub(data)
        if url.path.startswith("/api/instances/"):
            return self._instances(url.path, data)
        if url.path == "/api/job/stop":
            j = jobs.get(data.get("id"))
            if j:
                j.stop = True
            return self._send(200, {"job": j.view() if j else None})
        if url.path in ("/api/coverage/file", "/api/coverage/new"):
            try:
                a = proxy.GATE.d.get("active")
                if url.path.endswith("new"):
                    if not a:
                        raise ValueError("Choose a program under Scope and rules first.")
                    coverage.create(program_key(a), a["name"])
                else:
                    coverage.choose(program_key(a), str(data.get("file") or ""))
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            a = proxy.GATE.d.get("active")
            return self._send(200, coverage.view(program_key(a), a["name"] if a else ""))
        if url.path in ("/api/proxy/label", "/api/workspace/check"):
            h = History(proxy.HISTORY_DB)
            try:
                if url.path.endswith("check"):
                    return self._send(200, ws_check.run(h, proxy.GATE, ab.parse_numbers(str(data.get("flows") or "")), proxy.STATE["marker"]))
                fid = int(data.get("id") or 0)
                if not h.get(fid):
                    return self._send(404, {"error": "That request is not in the history."})
                h.set_label(fid, data.get("who"), data.get("note"))
                return self._send(200, h.get(fid))
            except (ValueError, TypeError) as e:
                return self._send(400, {"error": str(e)})
            finally:
                h.close()
        if url.path.startswith("/api/ws/"):
            try:
                if url.path == "/api/ws/connect":
                    h = History(proxy.HISTORY_DB)
                    try:
                        sid = wsrep.connect(str(data.get("url") or ""), str(data.get("headers") or ""), proxy.GATE, h,
                                            proxy.STATE["marker"], proxy.HISTORY_DB)
                    finally:
                        h.close()
                    return self._send(200, wsrep.view(sid))
                if url.path == "/api/ws/send":
                    wsrep.send(str(data.get("id") or ""), str(data.get("text") or ""), bool(data.get("binary")))
                elif url.path == "/api/ws/close":
                    wsrep.close(str(data.get("id") or ""))
                else:
                    return self._send(404, {"error": "not found"})
                return self._send(200, wsrep.view(str(data.get("id") or "")) or {})
            except wsrep.Blocked as e:
                return self._send(409, {"error": str(e)})
            except (ValueError, OSError) as e:
                return self._send(400, {"error": str(e)})
        if url.path.startswith("/api/callback/"):
            try:
                if url.path == "/api/callback/start":
                    callback.start_tunnel(self.cfg)
                elif url.path == "/api/callback/stop":
                    callback.stop_tunnel()
                elif url.path == "/api/callback/token":
                    made = callback.new_token(proxy.HISTORY_DB, str(data.get("label") or ""))
                elif url.path == "/api/callback/clear":
                    callback.clear(proxy.HISTORY_DB)
                elif url.path == "/api/callback/response":
                    callback.set_response(proxy.HISTORY_DB, data.get("token"), data.get("status") or 200,
                                          data.get("ctype") or "application/json", str(data.get("body") or ""))
                else:
                    return self._send(404, {"error": "not found"})
            except RuntimeError as e:
                return self._send(409, {"error": str(e)})
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            d = callback.view(proxy.HISTORY_DB)
            if url.path == "/api/callback/token":
                d["token"] = made
            d["cloudflared"] = bool(callback.find_cloudflared(self.cfg))
            d["tools"] = callback.TOOLS
            return self._send(200, d)
        if url.path.startswith("/api/rules/"):
            try:
                rid = int(data.get("id") or 0)
                if url.path == "/api/rules/save":
                    rules = proxy.RULES.save(data)
                elif url.path == "/api/rules/toggle":
                    rules = proxy.RULES.toggle(rid, data.get("on"))
                elif url.path == "/api/rules/delete":
                    rules = proxy.RULES.delete(rid)
                else:
                    return self._send(404, {"error": "not found"})
            except KeyError as e:
                return self._send(404, {"error": e.args[0]})
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            return self._send(200, {"rules": rules, "where": RULE_WHERE})
        if url.path.startswith("/api/poc/"):
            try:
                if url.path == "/api/poc/open":
                    return self._send(200, {"browser": proxy.open_url(self.cfg, str(data.get("url") or ""), str(data.get("profile") or ""))})
                if url.path == "/api/poc/clear":
                    poc.clear_log(proxy.HISTORY_DB)
                elif url.path == "/api/poc/save":
                    name = str(data.get("name") or "")
                    poc.write_file(name, str(data.get("text") if data.get("text") is not None else poc.STARTER))
                elif url.path == "/api/poc/delete":
                    poc.delete_file(str(data.get("name") or ""))
                else:
                    return self._send(404, {"error": "not found"})
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            except RuntimeError as e:
                return self._send(409, {"error": str(e)})
            return self._send(200, {"files": poc.files()})
        if url.path.startswith("/api/intercept/"):
            try:
                if url.path == "/api/intercept/settings":
                    proxy.INTERCEPT.save(data)
                elif url.path == "/api/intercept/decide":
                    raw = data.get("raw")
                    proxy.INTERCEPT.decide(int(data.get("id") or 0), str(data.get("action") or ""),
                                           str(raw) if isinstance(raw, str) else None)
                elif url.path == "/api/intercept/release":
                    proxy.INTERCEPT.release_all()
                else:
                    return self._send(404, {"error": "not found"})
            except KeyError as e:
                return self._send(404, {"error": e.args[0]})
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            return self._send(200, {"settings": proxy.INTERCEPT.settings(), "items": proxy.INTERCEPT.list()})
        if url.path == "/api/dom/settings":
            try:
                return self._send(200, proxy.DOM.save(data))
            except ValueError as e:
                return self._send(400, {"error": str(e)})
        if url.path == "/api/dom/clear":
            h = History(proxy.HISTORY_DB)
            try:
                DomLog(h.db).clear()
            finally:
                h.close()
            return self._send(200, {"ok": True})
        if url.path == "/api/scope":
            with proxy.GATE.lock:
                # What the page showed when you pressed Save. The rules are never confirmed for a program you did not look at.
                seen, now = data.pop("program", None), program_key(proxy.GATE.d.get("active"))
                if seen is not None and seen != now:
                    return self._send(409, {"error": "The program was switched after you opened this page. Nothing was saved. Check the new program first."})
                try:
                    proxy.GATE.update(data)
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
            return self._send(200, dict(proxy.GATE.view(), program=now))
        if url.path == "/api/scope/answer":      # your yes or no to a question from an assistant
            try:
                proxy.GATE.answer(data.get("id"), data.get("yes") is True)
            except (ValueError, TypeError) as e:
                return self._send(400, {"error": str(e)})
            return self._send(200, dict(proxy.GATE.view(), program=program_key(proxy.GATE.d.get("active"))))
        if url.path == "/api/quit":   # the Close button: stop serving, which ends the program
            self._send(200, {"ok": True})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return
        if url.path == "/api/codec/diff":
            a, b = str(data.get("a") or "").split("\n"), str(data.get("b") or "").split("\n")
            lines = list(difflib.unified_diff(a, b, "left", "right", n=3, lineterm=""))
            return self._send(200, {"same": not lines, "lines": lines[:5000]})
        if url.path in ("/api/brief/fetch", "/api/brief/paste"):
            active = proxy.GATE.d["active"] if proxy.GATE.defined() else None
            if not active:
                return self._send(409, {"error": "Choose a program under Scope and rules first."})
            try:
                if url.path.endswith("fetch"):
                    brief.fetch_bugcrowd(active)
                else:
                    brief.paste(active, data.get("text"))
            except ValueError as e:
                return self._send(409, {"error": str(e)})
            except Exception as e:
                return self._send(502, {"error": "The brief could not be fetched: %s" % e})
            return self._send(200, brief.state(active))
        if url.path == "/api/surface/seen":
            return self._send(200, surface.background(lambda: History(proxy.HISTORY_DB), proxy.GATE, seen=True))
        if url.path in ("/api/passive/scan", "/api/passive/reset"):
            h = History(proxy.HISTORY_DB)
            try:
                p = Passive(h)
                if url.path.endswith("reset"):
                    p.reset()
                    return self._send(200, {"ok": True})
                return self._send(200, p.scan(None))
            finally:
                h.close()
        if url.path.startswith("/api/workspace/"):
            h = History(proxy.HISTORY_DB)
            try:
                ws = Workspace(h)
                program = str(data.get("program") or q.get("program") or GENERAL)
                if not any(p["program"] == program for p in ws.programs()):
                    return self._send(404, {"error": "Unknown program."})
                item_id = int(q["id"]) if q.get("id", "").isdigit() else int(data.get("id") or 0)
                try:
                    if url.path == "/api/workspace/rules":
                        ws.set_rules(program, str(data.get("text") or ""))
                    elif url.path == "/api/workspace/item":
                        flow_id = int(data["flow_id"]) if str(data.get("flow_id") or "").isdigit() else None
                        if flow_id and not h.get(flow_id):
                            return self._send(404, {"error": "That request is not in the history."})
                        ws.save_item(program, str(data.get("kind") or ""), str(data.get("text") or ""), item_id,
                                     data.get("state"), flow_id)
                    elif url.path == "/api/workspace/delete":
                        ws.delete_item(program, item_id)
                    elif url.path == "/api/workspace/handover":
                        path, text = ws_export.write_handover(ws.page(program), proxy.GATE.view(),
                                                              [a["name"] for a in Accounts(h).all()], h.count())
                        return self._send(200, {"path": path, "text": text})
                    elif url.path == "/api/workspace/evidence":
                        flows = [f for f in (h.get(n) for n in ab.parse_numbers(str(data.get("flows") or ""))[:100]) if f]
                        if not flows:
                            return self._send(400, {"error": "Enter which requests to include, e.g. 12, 15-18."})
                        path, text = ws_export.write_evidence(str(data.get("title") or "Evidence").strip()[:120] or "Evidence",
                                                              ws.page(program)["name"], flows, data.get("redact") is not False,
                                                              [x for x in str(data.get("keep") or "").split("\n") if x.strip()])
                        return self._send(200, {"path": path, "flows": len(flows), "bytes": len(text.encode("utf-8")), "text": text})
                    else:
                        return self._send(404, {"error": "not found"})
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                return self._send(200, ws.page(program))
            finally:
                h.close()
        if url.path.startswith("/api/fuzzer/"):
            if url.path == "/api/fuzzer/stop":
                fuzz.JOB["stop"] = True
                return self._send(200, {"ok": True})
            if url.path == "/api/fuzzer/from-flow":
                h = History(proxy.HISTORY_DB)
                try:
                    f = h.get(int(q["id"])) if q.get("id", "").isdigit() else None
                    original = h.req_bytes(f["id"]) if f else None
                finally:
                    h.close()
                if not f:
                    return self._send(404, {"error": "That request is not in the history."})
                default = (f["scheme"] == "https" and f["port"] == 443) or (f["scheme"] == "http" and f["port"] == 80)
                return self._send(200, {"target": "%s://%s%s" % (f["scheme"], f["host"], "" if default else ":%d" % f["port"]),
                                        "raw": sender.raw_from_flow(f, original), "flow_id": f["id"]})
            raw, mode = str(data.get("raw") or ""), "all" if data.get("mode") == "all" else "sniper"
            source = data.get("source") if isinstance(data.get("source"), dict) else {}
            try:
                if url.path == "/api/fuzzer/plan":
                    p = fuzz.plan(raw, mode, source)
                    rate = max(float(proxy.GATE.d["rate"]), 0.1)
                    return self._send(200, {"positions": len(p["defaults"]), "payloads": p["payloads"], "cut": p["cut"],
                                            "requests": len(p["jobs"]) + 1, "seconds": round((len(p["jobs"]) + 1) / rate),
                                            "rate": rate, "max": fuzz.MAX_REQUESTS})
                if url.path == "/api/fuzzer/run":
                    fuzz.start(proxy.HISTORY_DB, proxy.GATE, str(data.get("target") or ""), raw, mode, source,
                               str(data.get("grep") or ""), bool(data.get("exact")), proxy.STATE["marker"],
                               int(data["flow_id"]) if str(data.get("flow_id") or "").isdigit() else 0)
                    return self._send(200, {"ok": True})
            except sender.Blocked as e:
                return self._send(409, {"error": str(e)})
            except (ValueError, RuntimeError) as e:
                return self._send(400, {"error": str(e)})
            return self._send(404, {"error": "not found"})
        if url.path.startswith("/api/ab/"):
            if url.path == "/api/ab/stop":
                ab.JOB["stop"] = True
                return self._send(200, {"ok": True})
            if url.path == "/api/ab/run":
                try:
                    spec = {"numbers": ab.parse_numbers(str(data.get("flows") or "")), "as_id": int(data.get("as_id") or 0),
                            "base_id": int(data.get("base_id") or 0), "check": int(data.get("check") or 0), "anon": bool(data.get("anon")),
                            "changing": bool(data.get("changing")), "marker": str(data.get("marker") or "").strip()}
                    ok, why = proxy.GATE.permit_tool("")
                    if not ok and "out of scope" not in why:
                        return self._send(409, {"error": why})
                    h = History(proxy.HISTORY_DB)
                    try:
                        if not Accounts(h).get(spec["as_id"]):
                            return self._send(400, {"error": "Choose which account to send the requests as."})
                    finally:
                        h.close()
                    ab.start(proxy.HISTORY_DB, proxy.GATE, spec, proxy.STATE["marker"])
                except (ValueError, RuntimeError) as e:
                    return self._send(400, {"error": str(e)})
                return self._send(200, {"ok": True})
            h = History(proxy.HISTORY_DB)
            try:
                acc = Accounts(h)
                acc_id = int(q["id"]) if q.get("id", "").isdigit() else int(data.get("id") or 0)
                if url.path == "/api/ab/account":
                    why = wrong_program(str(data.get("control") or ""), proxy.GATE)
                    if why:
                        return self._send(400, {"error": why})
                    new_id = acc.save(acc_id, str(data.get("name") or ""), parse_headers(str(data.get("headers") or "")),
                                      str(data.get("control") or ""), program_key(proxy.GATE.d.get("active")),
                                      str(data["hosts"]) if data.get("hosts") is not None else None)
                    return self._send(200, {"id": new_id, "accounts": acc.all()})
                if url.path == "/api/ab/refresh-setup":
                    if not acc.get(acc_id):
                        return self._send(404, {"error": "Unknown account."})
                    flow_id = int(data["flow_id"]) if str(data.get("flow_id") or "").isdigit() else 0
                    target = raw = ""
                    if flow_id:
                        f = h.get(flow_id)
                        if not f:
                            return self._send(404, {"error": "That request is not in the history."})
                        default = (f["scheme"] == "https" and f["port"] == 443) or (f["scheme"] == "http" and f["port"] == 80)
                        target = "%s://%s%s" % (f["scheme"], f["host"], "" if default else ":%d" % f["port"])
                        raw = sender.raw_from_flow(f)
                    try:
                        acc.set_refresh(acc_id, target, raw, str(data.get("token_regex") or ""), str(data.get("token_header") or ""))
                    except ValueError as e:
                        return self._send(400, {"error": str(e)})
                    return self._send(200, {"accounts": acc.all()})
                if url.path == "/api/ab/refresh":
                    a = acc.get(acc_id)
                    if not a:
                        return self._send(404, {"error": "Unknown account."})
                    why = acc.fits(a, program_key(proxy.GATE.d.get("active")))
                    if why:
                        return self._send(409, {"error": why})
                    ok, msg = ab_session.refresh(acc, a, proxy.GATE, h, proxy.STATE["marker"])
                    return self._send(200 if ok else 409, {"accounts": acc.all(), "message": msg} if ok else {"error": msg})
                if url.path == "/api/ab/account/delete":
                    acc.delete(acc_id)
                    return self._send(200, {"accounts": acc.all()})
            finally:
                h.close()
            return self._send(404, {"error": "not found"})
        if url.path.startswith("/api/repeater/"):
            h = History(proxy.HISTORY_DB)
            try:
                rep = Repeater(h)
                item_id = int(q["id"]) if q.get("id", "").isdigit() else int(data.get("id") or 0)
                name, target, raw = str(data.get("name") or ""), str(data.get("target") or ""), str(data.get("raw") or "")
                if url.path == "/api/repeater/from-flow":
                    f = h.get(item_id)
                    if not f:
                        return self._send(404, {"error": "Unknown request."})
                    default = (f["scheme"] == "https" and f["port"] == 443) or (f["scheme"] == "http" and f["port"] == 80)
                    target = "%s://%s%s" % (f["scheme"], f["host"], "" if default else ":%d" % f["port"])
                    new_id = rep.create("%s %s" % (f["method"], f["path"].split("?")[0][-60:]), target,
                                        sender.raw_from_flow(f, h.req_bytes(f["id"])), f["id"])
                    return self._send(200, rep.get(new_id))
                if url.path == "/api/repeater/new":
                    return self._send(200, rep.get(rep.create(name or "New request", target, raw or "GET / HTTP/1.1\nAccept: */*\n\n")))
                if not rep.get(item_id):
                    return self._send(404, {"error": "Unknown request."})
                if url.path == "/api/repeater/delete":
                    rep.delete(item_id)
                    return self._send(200, {"ok": True})
                rep.save(item_id, name, target, raw)
                if url.path == "/api/repeater/save":
                    return self._send(200, rep.get(item_id))
                if url.path == "/api/repeater/burst":
                    try:
                        ids, group = parallel.burst(target, raw, proxy.GATE, h, proxy.STATE["marker"], int(data.get("count") or 2),
                                                    original=rep.original(item_id))
                    except sender.Blocked as e:
                        return self._send(409, {"error": str(e)})
                    except ValueError as e:
                        return self._send(400, {"error": str(e)})
                    for fid in ids:
                        rep.add_send(item_id, fid)
                    rows = [h.get(fid) for fid in ids]
                    return self._send(200, {"flow_ids": ids, "item": rep.get(item_id), "group": group,
                                            "summary": [{"id": f["id"], "status": f["status"], "len": f["resp_len"],
                                                         "error": f["error"]} for f in rows if f]})
                if url.path == "/api/repeater/h2raw":
                    try:
                        flow_id, info = h2raw.send_h2raw(target, raw, proxy.GATE, h, proxy.STATE["marker"],
                                                         int(data.get("wait") or 10))
                    except sender.Blocked as e:
                        return self._send(409, {"error": str(e)})
                    except ValueError as e:
                        return self._send(400, {"error": str(e)})
                    rep.add_send(item_id, flow_id)
                    return self._send(200, {"flow_id": flow_id, "info": info})
                if url.path == "/api/repeater/raw":
                    try:
                        flow_id, info = rawsend.send_raw(target, raw, proxy.GATE, h, proxy.STATE["marker"],
                                                         int(data.get("wait") or 10))
                    except sender.Blocked as e:
                        return self._send(409, {"error": str(e)})
                    except ValueError as e:
                        return self._send(400, {"error": str(e)})
                    rep.add_send(item_id, flow_id)
                    return self._send(200, {"flow_id": flow_id, "info": info})
                if url.path == "/api/repeater/send":
                    try:
                        flow_id = sender.send(target, raw, proxy.GATE, h, proxy.STATE["marker"], original=rep.original(item_id))
                    except sender.Blocked as e:
                        return self._send(409, {"error": str(e)})
                    except ValueError as e:
                        return self._send(400, {"error": str(e)})
                    rep.add_send(item_id, flow_id)
                    return self._send(200, {"flow_id": flow_id, "item": rep.get(item_id)})
            finally:
                h.close()
            return self._send(404, {"error": "not found"})
        if url.path == "/api/scope/activate":
            if not activate_program(q.get("platform", ""), q.get("pid", "")):
                return self._send(404, {"error": "Unknown program."})
            return self._send(200, dict(proxy.GATE.view(), program=program_key(proxy.GATE.d.get("active"))))
        if url.path == "/api/scope/clear":
            proxy.GATE.clear()
            return self._send(200, dict(proxy.GATE.view(), program=program_key(proxy.GATE.d.get("active"))))
        if url.path == "/api/proxy/browser":
            try:
                return self._send(200, {"ok": True, "browser": proxy.open_browser(self.cfg, str(data.get("profile") or ""))})
            except Exception as e:
                return self._send(409, {"error": str(e)})
        if url.path == "/api/export":
            store = Store(DB)
            try:
                path = export_scope(store, q.get("platform", ""), q.get("pid", ""), os.path.join(SHARED, "scopes"))
            finally:
                store.close()
            return self._send(200 if path else 404, {"path": path} if path else {"error": "unknown program"})
        return self._send(404, {"error": "not found"})


def _chat_post(self, path, data):
    open_db = lambda: History(proxy.HISTORY_DB).db
    try:
        if path == "/api/chat/permission":     # Claude Code asks, through Shrike's MCP server; waits for the user
            allow, message = chat.ask(str(data.get("tool_name") or ""), data.get("input") or {})
            return self._send(200, {"allow": allow, "message": message})
        if path == "/api/chat/tool":
            name, args, agent = str(data.get("name") or ""), data.get("arguments") or {}, "Shrike's Assistant"
            if self._who() != "chat":                    # the chat in Shrike has already asked
                agent = agents.seen(self.headers, name)
                if agents.admit(agent) == "ask":
                    consent.check(proxy.GATE, name, args, who=agent)
            if name == "control_list":
                return self._send(200, {"text": control.listing()})
            if name == "control" and not agents.YOLO["on"]:
                raise ValueError(control.OFF)
            if agents.YOLO["on"]:
                kind, what = control.locked(proxy.GATE, name, args)
                if what:
                    consent.check(proxy.GATE, name, dict(args.get("fields") or {}, function=args.get("function")) if name == "control" else args, who=agent, what=what, kind=kind)
            if name == "control":
                call, change, fields = control.find(args)
                if change:
                    proxy.GATE.ai_note("%s used %s in YOLO mode. Fields: %s." % (agent, call, ", ".join(sorted(map(str, fields)))[:200] or "none"))
                return self._send(200, {"text": control.run(self.server.server_address[1], call, change, fields)})
            ctx = {"history_db": proxy.HISTORY_DB, "gate": proxy.GATE, "marker": proxy.STATE["marker"],
                   "surface": lambda: surface.background(lambda: History(proxy.HISTORY_DB), proxy.GATE),
                   "dom_view": lambda h, o: DomLog(h.db).view(o), "programs": find_programs, "activate": activate_program, "brief": brief_lines}
            proxy.GATE.free.on = agents.YOLO["on"]
            try:
                return self._send(200, {"text": chat_tools.run(name, args, ctx)})
            finally:
                proxy.GATE.free.on = False
        if path == "/api/chat/settings":
            return self._send(200, chat.save_settings(data))
        if path == "/api/chat/stop":
            chat.stop()
            return self._send(200, {"ok": True})
        if path == "/api/chat/decide":
            chat.decide(int(data.get("id") or 0), bool(data.get("allow")), str(data.get("note") or "")[:500])
            return self._send(200, {"pending": chat.pending()})
        h = History(proxy.HISTORY_DB)
        try:
            st = ChatStore(h.db)
            conv = int(data.get("conv") or 0)
            if path == "/api/chat/send":
                text = str(data.get("text") or "").strip()
                if not text:
                    raise ValueError("Write something first.")
                sett = chat.save_settings({k: data[k] for k in ("model", "mode") if k in data})
                if not conv or not st.conv(conv):
                    conv = st.new(text.split("\n")[0][:60], sett["model"])
                chat.start(self.cfg, proxy.HISTORY_DB, conv, text[:100000], sett["model"], sett["mode"],
                           "http://127.0.0.1:%d" % self.server.server_address[1], open_db)
                return self._send(200, {"conv": conv})
            if path == "/api/chat/delete":
                if chat.STATE["running"] and chat.STATE["conv"] == conv:
                    raise RuntimeError("Stop the answer first.")
                st.delete(conv)
                return self._send(200, {"ok": True})
            if path == "/api/chat/rename":
                st.rename(conv, str(data.get("title") or "").strip() or "Chat")
                return self._send(200, {"ok": True})
        finally:
            h.close()
    except KeyError as e:
        return self._send(404, {"error": e.args[0] if e.args else "unknown"})
    except (ValueError, RuntimeError) as e:
        return self._send(409 if isinstance(e, RuntimeError) else 400, {"error": str(e)})
    return self._send(404, {"error": "not found"})


def _scrub(self, data):
    """Cleaning, shrinking and archiving. Quick ones answer at once; the rest go on as a job you can follow."""
    action, host = str(data.get("action") or "preview"), str(data.get("host") or "")
    try:
        older = float(data.get("older_hours") or 0)
    except (TypeError, ValueError):
        older = 0
    pick = {"host": host, "older_hours": older}
    if host == "@scope":                                     # every host of the chosen program
        if not proxy.GATE.defined():
            return self._send(400, {"error": "No program is chosen."})
        h = History(proxy.HISTORY_DB)
        try:
            pick.update(host="", hosts=[r[0] for r in h.db.execute("SELECT DISTINCT host FROM flows") if proxy.GATE.in_scope(r[0])])
        finally:
            h.close()
    if action == "delete" and data.get("confirm") != "DELETE":
        return self._send(400, {"error": "Write DELETE to confirm."})
    try:
        if action == "archive":
            name = instances.clean(data.get("session"))
            instances.slot(name)
            dest = os.path.join(instances.folder(name), "history.sqlite")
            if name == instances.current():
                raise ValueError("Choose another name than the session you are in.")
            if instances.running(name):
                raise ValueError("The session %s is running. Close it first, or choose a new name." % name)
        elif action not in ("preview", "mask", "delete", "shrink"):
            return self._send(404, {"error": "not found"})

        def work(job):
            def progress(step="", done=0, total=0):
                job.progress(step, done, total) if not step.startswith("Compacting") else setattr(job, "step", step)
            h = History(proxy.HISTORY_DB)
            try:
                if action == "preview":
                    return scrub.preview(h.db, **pick)
                scrub.WHY[0] = ""
                if action == "mask":
                    return scrub.mask(h.db, "logins" if data.get("mode") == "logins" else "secrets", progress=progress, **pick)
                if action == "delete":
                    return scrub.delete(h.db, progress=progress, **pick)
                if action == "archive":
                    return dict(scrub.move_to(h.db, dest, progress=progress, **pick), session=name)
                before, copy = os.path.getsize(proxy.HISTORY_DB), ""
                if data.get("backup") is not False and scrub.unshared(h.db):       # nothing left to merge: only the file is rewritten
                    if instances.free_bytes() < before * 1.1 + 200_000_000:
                        raise RuntimeError("There is no room for a backup (%d MB). Free some space, or shrink without a backup." % (before >> 20))
                    folder = os.path.join(DATA, "backup")
                    os.makedirs(folder, exist_ok=True)
                    copy = os.path.join(folder, "history-%s.sqlite" % time.strftime("%Y%m%d-%H%M%S"))
                    import sqlite3
                    dst = sqlite3.connect(copy)
                    try:
                        progress("Making a backup")
                        h.db.backup(dst)               # in one go: in steps, every new request would start it over
                    finally:
                        dst.close()
                return dict(scrub.share_bodies(h.db, progress), before=before, after=os.path.getsize(proxy.HISTORY_DB), backup=copy)
            finally:
                h.close()

        def told(job):
            r = work(job)
            return dict(r, why=scrub.WHY[0]) if r.get("packed") is False else r
        job = jobs.start("preview" if action == "preview" else "history", told)
    except RuntimeError as e:
        return self._send(409, {"error": str(e)})
    except ValueError as e:
        return self._send(400, {"error": str(e)})
    end = time.time() + 20
    while job.running and time.time() < end:
        time.sleep(0.03)
    if job.running:
        return self._send(202, {"job": job.view()})
    return self._send(409, {"error": job.error}) if job.error else self._send(200, job.result)


def _instances_post(self, path, data):
    try:
        if path == "/api/instances/start":
            name = instances.clean(data.get("name")) if data.get("name") else ""
            if name and data.get("copy"):
                h = History(proxy.HISTORY_DB)
                try:
                    program = program_key(proxy.GATE.d.get("active"))
                    mine = [a for a in Accounts(h).all() if (a.get("program") or "") == program]
                finally:
                    h.close()
                instances.prepare(name, {k: v for k, v in proxy.GATE.d.items() if k not in ("saved", "switch_note")}, mine)
            return self._send(200, {"url": instances.start(name), "name": name})
        if path == "/api/instances/adopt":
            name = instances.clean(data.get("name"))
            job = jobs.start("adopt", lambda j: {"name": instances.adopt(name, data.get("folder"))})
            return self._send(202, {"job": job.view()})
    except (ValueError, RuntimeError) as e:
        return self._send(409 if isinstance(e, RuntimeError) else 400, {"error": str(e)})
    except OSError as e:
        return self._send(409, {"error": "The session could not be started: %s" % e})
    return self._send(404, {"error": "not found"})


Handler._chat_post = _chat_post
Handler._scrub = _scrub
Handler._instances = _instances_post


def start_worker():
    """The background reader (insight/worker.py), restarted if it ever stops. It ends with this process."""
    import subprocess
    exe = chat._python()
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

    def keep():
        while True:
            try:
                p = subprocess.Popen([exe, "-m", "shrike.insight.worker", proxy.HISTORY_DB], cwd=ROOT, env=paths.child_env(), stdin=subprocess.PIPE,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)
                p.wait()
            except OSError as e:
                log("error: background reading did not start: %s" % e)
            time.sleep(60)
    threading.Thread(target=keep, daemon=True).start()


def prune_loop(keep_days):
    """[proxy] keep_days in config.ini: old exchanges are deleted at start and then every six hours. Saved ones stay."""
    while True:
        try:
            h = History(proxy.HISTORY_DB)
            try:
                n = scrub.prune(h.db, keep_days)
            finally:
                h.close()
            if n:
                log("History: %d requests older than %g days deleted." % (n, keep_days))
        except Exception as e:
            log("The history could not be thinned out: %s" % e)
        time.sleep(6 * 3600)


def access_text():
    return "This window is not connected to Shrike any more. Close it and start Shrike again to get a new one."


LOCKED = """<!doctype html><html lang="en"><meta charset="utf-8"><title>Shrike</title><link rel="stylesheet" href="/app.css">
<body class="locked"><h1>This window is not connected</h1>
<p>Only a window that Shrike opened itself can use it, so that other programs and pages cannot.</p>
<p>Start Shrike again to get a new window. If it is already running, that only opens the window.</p></body></html>"""


def show_window(cfg, url):
    try:
        if cfg["app"].getboolean("own_window") and proxy.open_app_window(cfg, url):
            return
    except Exception:
        pass
    webbrowser.open(url)


def main():
    paths.close_folder()
    os.makedirs(DATA, exist_ok=True)
    quiet = sys.stdout is None
    if sys.stdout is None or sys.stderr is None:   # started without a console window: keep messages in a file
        sys.stdout = sys.stderr = open(os.path.join(DATA, "shrike.log"), "a", encoding="utf-8", buffering=1)
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="shrike", description="Shrike: a local bug bounty workbench. Without a command it opens the workbench.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog="""commands:
  shrike mcp                  the MCP server for Claude and other assistants
  shrike background on        keep the radar and code watching going while Shrike is closed (Windows); also off, status
  shrike shortcut             an icon on the desktop and in the Start menu, or in the program menu on Linux
  shrike radar                the scope radar on the command line
  shrike --version            the version""")
    ap.add_argument("--port", type=int, default=None, help="the app's port; the session decides it when left out")
    ap.add_argument("--session", "--instance", default="", help="a session of its own: scope, history, accounts, browsers and ports")
    ap.add_argument("--home", default="", help="the folder for settings, traffic and reports")
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser")
    ap.add_argument("--no-radar", action="store_true", help="only show what is stored, fetch nothing")
    ap.add_argument("--no-proxy", action="store_true", help="do not start the proxy")
    ap.add_argument("--no-poc", action="store_true", help="do not start the PoC server")
    ap.add_argument("--no-callback", action="store_true", help="do not start the callback listener")
    ap.add_argument("--yolo", action="store_true", help="turn on YOLO mode at once: agents may do everything without asking, except delete and loosen the limits")
    a = ap.parse_args()
    try:
        a.port = a.port or instances.port(PORT)
    except ValueError as e:
        print(e)
        return
    os.makedirs(DATA, exist_ok=True)
    url = "http://127.0.0.1:%d/" % a.port
    try:
        srv = Server(("127.0.0.1", a.port), Handler)
    except OSError:
        print("Shrike is already running on port %d. Close it first if you want to restart." % a.port)
        try:
            link = access.new_link(a.port, instances.current())
        except (OSError, ValueError, KeyError):
            print("It did not give a new window. Something else may be using the port.")
            if quiet:
                shortcut.tell("Shrike could not start. Port %d is in use, by an older Shrike or by another program. Close it and try again." % a.port)
            return
        if a.no_browser:
            print("Open this once: " + link)
        else:
            show_window(load_config(), link)
        return
    access.publish(instances.current())
    access.tool_key()
    Store(DB).close()
    try:
        n = keystore.seal_file(os.path.join(ROOT, "config.ini"))
        if n:
            log("%d API token%s in config.ini encrypted for this Windows account." % (n, "" if n == 1 else "s"))
    except (OSError, ValueError) as e:
        log("error: the API tokens could not be encrypted: %s" % e)
    Handler.cfg = load_config()
    History.active_program = staticmethod(proxy.program)
    scrub.BUSY[0] = proxy.GATE.set_busy
    History.interrupt = staticmethod(lambda: proxy.GATE.busy and "The database is being compacted. Search again in a while.")
    History(proxy.HISTORY_DB).close()
    start_worker()
    history_mod.MASK_LOGINS = Handler.cfg.getboolean("proxy", "mask_logins", fallback=True)
    net.ALLOW_LOCAL[0] = Handler.cfg.getboolean("proxy", "local_targets", fallback=False)
    net.OWN.update({a.port, instances.port(Handler.cfg.getint("proxy", "port", fallback=9778)), instances.port(Handler.cfg.getint("poc", "port", fallback=poc.PORT)),
                    instances.port(Handler.cfg.getint("callback", "port", fallback=callback.PORT))})
    keep_days = Handler.cfg.getfloat("proxy", "keep_days", fallback=0)
    if keep_days > 0:
        threading.Thread(target=prune_loop, args=(keep_days,), daemon=True).start()
    if not a.no_proxy:
        proxy.start(Handler.cfg)
    if not a.no_poc:
        poc.start(proxy.HISTORY_DB, instances.port(Handler.cfg.getint("poc", "port", fallback=poc.PORT)),
                  lambda host: proxy.GATE.defined() and proxy.GATE.in_scope(host))
    if not a.no_callback:
        import atexit
        callback.start_listener(proxy.HISTORY_DB, instances.port(Handler.cfg.getint("callback", "port", fallback=callback.PORT)),
                                lambda title, msg: notify(Handler.cfg, title, msg))
        atexit.register(callback.stop_tunnel)       # the tunnel never outlives Shrike
    if a.yolo or os.environ.get("SHRIKE_YOLO") == "1":
        agents.yolo(True, start=True)
        os.environ["SHRIKE_YOLO"] = "1"                 # and so do sessions started from here
        print("YOLO mode is on: agents may use everything and see logins without asking. Deleting, and wider scope or limits, still ask.")
    if a.no_radar:
        os.environ["SHRIKE_NO_RADAR"] = "1"             # sessions started from here keep the radar off too
    STATE["radar_on"] = os.environ.get("SHRIKE_NO_RADAR") != "1"
    if STATE["radar_on"]:
        threading.Thread(target=radar_loop, args=(Handler.cfg,), daemon=True).start()
    threading.Thread(target=watch_loop, args=(Handler.cfg,), daemon=True).start()
    print("Shrike %s  ->  %s   (Ctrl+C stops it)" % (__version__, url))
    if not a.no_browser:
        threading.Timer(0.8, lambda: show_window(Handler.cfg, url + "open?code=" + access.once())).start()
    else:
        print("Open this once: %sopen?code=%s" % (url, access.once(24 * 3600)))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    proxy.GATE.closing = True
    if not proxy.shutdown():
        log("error: %d requests could not be saved before Shrike closed." % proxy.WRITER[0].waiting())
    print("Shrike is closed")

"""SQLite history of every request any Shrike tool has seen or sent.

Response bodies from BLOB_MIN bytes and up are stored once each, compressed, in the table blobs and pointed at by
flows.resp_hash. The same script loaded a hundred times takes the space of one. Older rows may still hold their
body in flows.resp_body until "Krymp databasen" has moved it; everything here reads both kinds."""
import hashlib
import json
import queue
import re
import sqlite3
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor

from . import locks, scrub

MAX_BODY = 5 * 1024 * 1024   # stored bytes per body; the true length is kept beside it
SHOW_BODY = 300 * 1024       # bytes sent to the screen per body
MASK_LOGINS = True           # passwords and card details are masked as a request is saved ([proxy] mask_logins in config.ini)
OUTSIDE_KEEP = 5000          # rows kept in the log of traffic outside scope
BLOB_MIN = 1024

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows(
  id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT UNIQUE, ts REAL, tool TEXT,
  method TEXT, scheme TEXT, host TEXT, port INT, path TEXT, http_version TEXT,
  status INT, mime TEXT, req_headers TEXT, req_body BLOB, req_len INT,
  resp_headers TEXT, resp_body BLOB, resp_len INT, duration REAL, error TEXT,
  ws_count INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS ws(
  id INTEGER PRIMARY KEY AUTOINCREMENT, flow_id INT, ts REAL, from_client INT,
  is_text INT, content BLOB, len INT);
CREATE TABLE IF NOT EXISTS outside(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, method TEXT, scheme TEXT, host TEXT, path TEXT, status INT);
CREATE TABLE IF NOT EXISTS blobs(hash BLOB PRIMARY KEY, zip INT, size INT, data BLOB) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hist_meta(key TEXT PRIMARY KEY, value TEXT);
CREATE INDEX IF NOT EXISTS flows_ts ON flows(ts);
CREATE INDEX IF NOT EXISTS flows_host ON flows(host);
CREATE INDEX IF NOT EXISTS ws_flow ON ws(flow_id);
"""
ADDED = (("resp_hash", "BLOB"), ("program", "TEXT DEFAULT ''"), ("who", "TEXT DEFAULT ''"), ("note", "TEXT DEFAULT ''"),
         ("masked", "INT DEFAULT 0"))
LIST_COLS = "id, ts, tool, method, scheme, host, port, path, status, mime, req_len, resp_len, duration, error, ws_count, who, note, program"
# What older histories call these. The rows are left as they were recorded, and read as if they had today's words.
OLD_WORDS = {"proxy-ändrad": "proxy-edited", "svar-ändrat": "response-edited", "proxy-släppt": "proxy-dropped", "proxy-stoppad": "proxy-blocked", "proxy-regel": "proxy-rule",
             "proxy-omkörd": "proxy-resent", "chatt": "assistant", "repeater-parallell": "parallel", "repeater-parallell-h2": "parallel-h2", "ingen inloggning": "no login"}
_ready = set()
_ready_lock = threading.Lock()


def _row(r):
    d = {k: r[k] for k in LIST_COLS.split(", ")}
    d["tool"], d["who"] = OLD_WORDS.get(d["tool"], d["tool"]), OLD_WORDS.get(d["who"], d["who"])
    return d


def pack(raw):
    """(hash, zip, size, data) for the blobs table."""
    z = zlib.compress(raw, 6)
    small = len(z) < len(raw) * 0.95
    return hashlib.sha256(raw).digest(), int(small), len(raw), z if small else raw


def _clean(s):
    """Text SQLite can store: odd bytes from the wire can leave half characters in a Python string."""
    return s.encode("utf-8", "replace").decode("utf-8") if isinstance(s, str) else s


def unpack(zipped, data):
    return zlib.decompress(data) if zipped else bytes(data)


class History:
    active_program = None        # a function that names the active program; the app sets it once at start
    interrupt = None             # a function that says why long searches must stop now ('' = they need not)

    def __init__(self, path, timeout=20):
        self.path = path
        self.searched_to = 0         # set by a deep search that ran out of time: it got back to this id
        self.program = History.active_program
        self.db = sqlite3.connect(path, timeout=timeout)
        self.db.row_factory = sqlite3.Row
        key = str(path)
        if path == ":memory:" or key not in _ready:
            with _ready_lock:
                if path != ":memory:":
                    self.db.execute("PRAGMA journal_mode=WAL")
                self.db.executescript(SCHEMA)
                have = {r[1] for r in self.db.execute("PRAGMA table_info(flows)")}
                for col, kind in ADDED:
                    if col not in have:
                        self.db.execute("ALTER TABLE flows ADD COLUMN %s %s" % (col, kind))
                self.db.execute("CREATE INDEX IF NOT EXISTS flows_hash ON flows(resp_hash) WHERE resp_hash IS NOT NULL")
                self.db.execute("CREATE INDEX IF NOT EXISTS flows_who ON flows(program, who)")
                locks.setup(self.db)
                # From this row on, ts is when a proxied request really left (after any wait for the pace).
                self.db.execute("INSERT OR IGNORE INTO hist_meta VALUES('sent_time_from', (SELECT COALESCE(MAX(id),0)+1 FROM flows))")
                self.db.commit()
                if path != ":memory:":
                    _ready.add(key)

    def close(self):
        self.db.close()

    def meta(self, key, default=""):
        r = self.db.execute("SELECT value FROM hist_meta WHERE key=?", (key,)).fetchone()
        return r[0] if r else default

    # -- writing --
    def put_blob(self, raw):
        """Stores one body (or finds the copy that is already there) and returns its hash. The caller commits."""
        h = hashlib.sha256(raw).digest()
        if not self.db.in_transaction:         # look and use under one lock: a cleaning run must not remove it in between
            self.db.execute("BEGIN IMMEDIATE")
        if not self.db.execute("SELECT 1 FROM blobs WHERE hash=?", (h,)).fetchone():
            self.db.execute("INSERT OR IGNORE INTO blobs(hash,zip,size,data) VALUES(?,?,?,?)", pack(raw))
        return h

    patience = 300           # seconds a tool's save waits for a busy database: what was sent must be recorded

    def save(self, *args, **kw):
        end = time.time() + self.patience
        while True:
            try:
                return self._save(*args, **kw)
            except sqlite3.OperationalError as e:
                self.db.rollback()
                if "locked" not in str(e) and "busy" not in str(e) or time.time() >= end:
                    raise
                time.sleep(0.2)

    def _save(self, uid, tool, method, scheme, host, port, path, http_version, req_headers, req_body,
             status=None, resp_headers=None, resp_body=None, duration=None, error="", ts=None, resp_len=None, who=None, profile=""):
        """resp_len: set only for bodies that were streamed and not stored (-1 = size unknown).
        who: the account a tool sent as; worked out from the login headers when it is not given."""
        req_body, resp_body, masked = req_body or b"", resp_body or b"", False
        true_req = len(req_body)
        if MASK_LOGINS and req_body and len(req_body) <= 1024 * 1024:
            try:
                req_body, masked = scrub.mask_body(req_body, scrub.SAVE_FIELD)
            except Exception:                  # keep the exchange, without the content that could not be cleaned
                req_body, masked = scrub.MASK.encode("utf-8"), True
        path, error = _clean(path), _clean(error)
        mime = ""
        for k, v in resp_headers or []:
            if k.lower() == "content-type":
                mime = v.split(";")[0].strip().lower()
        if who is None:
            from ..ab import who as labels
            who = labels.label(self.db, req_headers, profile)
        stored, rhash = resp_body[:MAX_BODY], None
        if len(stored) >= BLOB_MIN:
            rhash, stored = self.put_blob(bytes(stored)), None
        self.db.execute(
            "INSERT INTO flows(uid,ts,tool,method,scheme,host,port,path,http_version,status,mime,req_headers,"
            "req_body,req_len,resp_headers,resp_body,resp_len,duration,error,resp_hash,program,who,masked) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(uid) DO UPDATE SET status=excluded.status, mime=excluded.mime, resp_headers=excluded.resp_headers,"
            "resp_body=excluded.resp_body, resp_len=excluded.resp_len, duration=excluded.duration, error=excluded.error,"
            "resp_hash=excluded.resp_hash",
            (uid, ts or time.time(), tool, method, scheme, host, port, path, http_version, status, mime,
             json.dumps(req_headers), req_body[:MAX_BODY], true_req,
             json.dumps(resp_headers or []), stored,
             len(resp_body) if resp_len is None else resp_len, duration, error, rhash,
             (self.program() if self.program else "") or "", who or "", int(masked)))
        self.db.commit()

    def save_outside(self, method, scheme, host, path, status, ts=None):
        """Traffic outside scope: only where it went. No headers, no content, and the query string is cut off."""
        self.db.execute("INSERT INTO outside(ts,method,scheme,host,path,status) VALUES(?,?,?,?,?,?)",
                        (ts or time.time(), method, scheme, host, (path or "/").split("?")[0][:300], status))
        self.db.execute("DELETE FROM outside WHERE id <= (SELECT MAX(id) FROM outside) - ?", (OUTSIDE_KEEP,))
        self.db.commit()

    def list_outside(self, limit=300):
        return [dict(r) for r in self.db.execute(
            "SELECT id, ts, method, scheme, host, path, status FROM outside ORDER BY id DESC LIMIT ?", (min(int(limit), 1000),))]

    def id_of(self, uid):
        r = self.db.execute("SELECT id FROM flows WHERE uid=?", (uid,)).fetchone()
        return r["id"] if r else None

    def save_ws(self, uid, from_client, is_text, content, ts=None):
        r = self.db.execute("SELECT id FROM flows WHERE uid=?", (uid,)).fetchone()
        if not r:
            return
        content = content or b""
        self.db.execute("INSERT INTO ws(flow_id,ts,from_client,is_text,content,len) VALUES(?,?,?,?,?,?)",
                        (r["id"], ts or time.time(), int(from_client), int(is_text), content[:MAX_BODY], len(content)))
        self.db.execute("UPDATE flows SET ws_count=ws_count+1 WHERE id=?", (r["id"],))
        self.db.commit()

    def set_label(self, flow_id, who=None, note=None):
        """Your own words for one exchange: which account sent it, and what the step was."""
        if who is not None:
            self.db.execute("UPDATE flows SET who=? WHERE id=?", (str(who).strip()[:60], int(flow_id)))
        if note is not None:
            self.db.execute("UPDATE flows SET note=? WHERE id=?", (str(note).strip()[:300], int(flow_id)))
        self.db.commit()

    # -- reading (app) --
    def count(self):
        return self.db.execute("SELECT COUNT(*) FROM flows").fetchone()[0]

    def hosts(self):
        return [r[0] for r in self.db.execute("SELECT host FROM flows GROUP BY host ORDER BY COUNT(*) DESC LIMIT 200")]

    def senders(self):
        return sorted({OLD_WORDS.get(r[0], r[0]) for r in self.db.execute("SELECT DISTINCT who FROM (SELECT who FROM flows ORDER BY id DESC LIMIT 20000) WHERE who<>'' ORDER BY who LIMIT 50")})

    def blob(self, h):
        r = self.db.execute("SELECT zip, data FROM blobs WHERE hash=?", (h,)).fetchone() if h else None
        return unpack(r["zip"], r["data"]) if r else b""

    def resp_bytes(self, flow_id):
        r = self.db.execute("SELECT resp_hash, resp_body FROM flows WHERE id=?", (flow_id,)).fetchone()
        if not r:
            return b""
        return self.blob(r["resp_hash"]) if r["resp_hash"] else bytes(r["resp_body"] or b"")

    def req_bytes(self, flow_id):
        """(stored bytes, true length) of a request body, exactly as it was recorded."""
        r = self.db.execute("SELECT req_body, req_len FROM flows WHERE id=?", (flow_id,)).fetchone()
        return (bytes(r["req_body"] or b""), r["req_len"] or 0) if r else (b"", 0)

    def list(self, q, budget=None):
        """budget: seconds a deep search may take. If it runs out, searched_to holds the id it got back to."""
        self.searched_to = 0
        sql, args = "SELECT %s FROM flows WHERE 1=1" % LIST_COLS, []
        for key, op in (("after", ">"), ("before", "<")):
            if q.get(key):
                sql += " AND id%s?" % op
                args.append(int(q[key]))
        for key, col in (("host", "host"), ("who", "who"), ("tool", "tool"), ("program", "program")):
            if q.get(key):
                words = ["" if q[key] == "-" else q[key]] + [old for old, new in OLD_WORDS.items() if new == q[key] and col in ("who", "tool")]
                sql += " AND %s IN (%s)" % (col, ",".join("?" * len(words)))
                args += words
        if q.get("method") == "@write":            # everything that is meant to change something
            sql += " AND method NOT IN ('GET','HEAD','OPTIONS')"
        elif q.get("method"):
            sql += " AND method=?"
            args.append(q["method"].upper())
        if q.get("since"):
            sql += " AND ts>=?"
            args.append(float(q["since"]))
        if q.get("until"):
            sql += " AND ts<=?"
            args.append(float(q["until"]))
        if q.get("status") == "errors":
            sql += " AND status>=400"
        elif q.get("status") in ("2", "3", "4", "5"):
            sql += " AND status BETWEEN ? AND ?"
            args += [int(q["status"]) * 100, int(q["status"]) * 100 + 99]
        elif re.fullmatch(r"[1-5]\d\d", str(q.get("status") or "")):
            sql += " AND status=?"
            args.append(int(q["status"]))
        limit = max(1, min(int(q.get("limit") or 200), 500))
        needle = q.get("q") or ""
        if needle and q.get("deep") == "1":
            return self._deep(sql, args, needle, limit, budget)
        if needle:
            like = "%" + needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            sql += " AND (host LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\' OR note LIKE ? ESCAPE '\\')"
            args += [like, like, like]
        return [_row(r) for r in self.db.execute(sql + " ORDER BY id DESC LIMIT %d" % limit, args)]

    def _deep(self, sql, args, needle, limit, budget=None):
        """Also headers and bodies, newest first. Each stored body is searched once, however many requests returned it;
        unpacking runs on several cores."""
        low, raw, seen, out = needle.lower(), needle.encode("utf-8"), {}, []
        end = time.time() + budget if budget else None
        look = lambda b: raw in unpack(b[0], b[1])
        rows = self.db.execute(sql.replace("SELECT ", "SELECT req_headers, resp_headers, req_body, resp_hash, ", 1) + " ORDER BY id DESC", args)
        with ThreadPoolExecutor(4) as pool:
            while True:
                part = rows.fetchmany(16)
                if not part:
                    return out
                why = History.interrupt() if History.interrupt else ""
                if why:
                    raise RuntimeError(why)
                hits = [low in (r["host"] + " " + r["path"] + " " + (r["note"] or "")).lower() or low in _plain(r["req_headers"])
                        or low in _plain(r["resp_headers"]) or raw in bytes(r["req_body"] or b"") for r in part]
                want = list({r["resp_hash"] for r, hit in zip(part, hits) if not hit and r["resp_hash"] is not None and r["resp_hash"] not in seen})
                data = [self.db.execute("SELECT zip, data FROM blobs WHERE hash=?", (h,)).fetchone() for h in want]
                seen.update(zip(want, pool.map(look, [(b["zip"], b["data"]) if b else (0, b"") for b in data])))
                for r, hit in zip(part, hits):
                    if not hit:
                        hit = seen[r["resp_hash"]] if r["resp_hash"] is not None else raw in self.resp_bytes(r["id"])
                    if hit:
                        out.append(_row(r))
                        if len(out) >= limit:
                            return out
                    if end and time.time() > end:
                        self.searched_to = r["id"]
                        return out

    @staticmethod
    def _body(raw, true_len, show=None):
        show = show or SHOW_BODY  # full=1 on /api/proxy/flow asks for everything that was stored (MAX_BODY)
        raw = bytes(raw or b"")
        if not raw:  # a length without stored bytes = a large body that was streamed past
            return {"text": "", "binary": False, "len": true_len or 0, "cut": False, "skipped": bool(true_len)}
        if b"\x00" in raw[:4000]:
            return {"text": "", "binary": True, "len": true_len, "cut": False}
        return {"text": raw[:show].decode("utf-8", "replace"), "binary": False, "len": true_len,
                "cut": len(raw) > show or (true_len or 0) > MAX_BODY}

    def get(self, flow_id, full=False):
        show = MAX_BODY if full else None
        r = self.db.execute("SELECT * FROM flows WHERE id=?", (flow_id,)).fetchone()
        if not r:
            return None
        d = _row(r)
        d["http_version"], d["masked"] = r["http_version"], bool(r["masked"])
        d["req_headers"] = json.loads(r["req_headers"] or "[]")
        d["resp_headers"] = json.loads(r["resp_headers"] or "[]")
        d["req_body"] = self._body(r["req_body"], r["req_len"], show)
        d["resp_body"] = self._body(self.blob(r["resp_hash"]) if r["resp_hash"] else r["resp_body"], r["resp_len"], show)
        d["resp_hash"] = r["resp_hash"].hex() if r["resp_hash"] else ""
        d["ws"] = []
        for m in self.db.execute("SELECT ts, from_client, is_text, content, len FROM ws WHERE flow_id=? ORDER BY id LIMIT 500",
                                 (flow_id,)):
            raw = bytes(m["content"] or b"")
            d["ws"].append({"ts": m["ts"], "from_client": m["from_client"], "len": m["len"],
                            "text": raw[:20000].decode("utf-8", "replace") if m["is_text"] else "",
                            "binary": not m["is_text"]})
        return d


def _plain(headers_json):
    """Header JSON as lower-case text with its escapes undone, so a search for å or a quote works."""
    s = headers_json or ""
    if "\\" in s:
        try:
            s = "\n".join("%s: %s" % (k, v) for k, v in json.loads(s))
        except (ValueError, TypeError):
            pass
    else:
        s = s.replace('", "', ": ")
    return s.lower()


class Writer:
    """The proxy's way into the history: a queue and a thread of its own. A slow or locked database (a cleaning
    run, another tool writing) never holds up the browser, and nothing is lost while it lasts."""
    MAX_WAITING = 300 * 1024 * 1024

    def __init__(self, path, program=None):
        self.path, self.program = path, program
        self.q, self.size, self.errors = queue.Queue(), 0, 0
        self._lock = threading.Lock()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _put(self, name, args, kw, weight):
        with self._lock:
            if name == "save" and self.size + weight > self.MAX_WAITING:      # keep the request, let the big body go
                body = kw.get("resp_body") or b""
                kw = dict(kw, resp_body=b"", resp_len=len(body) or None, error=(kw.get("error") or "") + " The response was not saved: the database was busy.")
                weight = 1000
            self.size += weight
        self.q.put((name, args, kw, weight))

    def save(self, *args, **kw):
        kw.setdefault("ts", time.time())
        if self.program:
            kw["_program"] = self.program()     # as it was when the request went, not when the queue got to it
        self._put("save", args, kw, 1000 + len(kw.get("resp_body") or b"") + sum(len(a) for a in args if isinstance(a, bytes)))

    def dom_add(self, report):
        self._put("dom_add", (report,), {}, 2000)

    def dom_page(self, *args):
        self._put("dom_page", args, {}, 500)

    def save_outside(self, *args, **kw):
        self._put("save_outside", args, kw, 500)

    def save_ws(self, uid, from_client, is_text, content, ts=None):
        self._put("save_ws", (uid, from_client, is_text, content, ts or time.time()), {}, 500 + len(content or b""))

    def waiting(self):
        return self.q.qsize()

    def flush(self, timeout=30):
        end = time.time() + timeout
        while self.q.unfinished_tasks and time.time() < end:
            time.sleep(0.02)
        return not self.q.unfinished_tasks

    def _run(self):
        import logging
        h = dom = None
        while True:
            name, args, kw, weight = self.q.get()
            program = kw.pop("_program", "")
            while True:
                try:
                    if h is None:
                        h, dom = History(self.path, timeout=5), None
                        h.patience = 0
                    h.program = lambda: program
                    if name.startswith("dom_"):
                        from .domwatch import DomLog
                        dom = dom or DomLog(h.db)
                        (dom.add if name == "dom_add" else dom.page_status)(*args)
                    else:
                        getattr(h, name)(*args, **kw)
                    break
                except sqlite3.OperationalError as e:
                    try:
                        h and h.db.rollback()
                    except sqlite3.Error:
                        pass
                    if "locked" in str(e) or "busy" in str(e):
                        time.sleep(0.5)
                        continue
                    self.errors += 1
                    logging.getLogger("shrike").error("history: %s", e)
                    break
                except Exception as e:
                    try:
                        h and h.db.rollback()
                    except sqlite3.Error:
                        pass
                    self.errors += 1
                    logging.getLogger("shrike").error("history: %s: %s", type(e).__name__, e)
                    break
            with self._lock:
                self.size -= weight
            self.q.task_done()

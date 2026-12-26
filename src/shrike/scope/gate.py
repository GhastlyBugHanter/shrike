"""The gate: which hosts are in scope, how fast tools may go, and the pause switch.

The proxy asks record(host) before saving. Active tools (repeater, fuzzer, ...) must call
permit_tool(host) before every request and wait(host) to keep the pace."""
import json
import os
import re
import threading
import time
import urllib.parse

from .pace import Pacer

PASS_HOST = re.compile(r"(?=.{4,253}$)[a-z0-9-]+(\.[a-z0-9-]+)+")   # exact host names only, no wildcards
NOT_HOSTS = re.compile(r"android|ios|apple|play|mobile|executable|hardware|smart|binary|download", re.I)
HEADER_MARKER = re.compile(r"^(x(?:-[a-z0-9]+)+):[ \t]*([\x21-\x7e][\x20-\x7e]*)$", re.I)

LONGEST = 2000          # characters in one scope row


def marker_header(marker):
    """Some programs want the marker as a header of its own ('X-HackerOne-Handle: name') and not at the end
    of the User-Agent. A marker written as 'X-Name: value' is sent that way: returns (name, value), else None."""
    m = HEADER_MARKER.match((marker or "").strip())
    return (m.group(1), m.group(2).strip()) if m else None


def parse_target(target, kind=""):
    """Turn one scope row into a host pattern ('app.x.com', '*.x.com'), or None if it is not a web host."""
    s = (target or "").strip().lower()
    if len(s) > LONGEST:
        return None
    has_scheme = "://" in s
    if not s or (NOT_HOSTS.search(kind or "") and not has_scheme):
        return None
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)
    s = re.split(r"[/?#\s]", s)[0].rsplit("@", 1)[-1]
    host = re.sub(r":\d+$", "", s)
    host = re.sub(r"<[^>]*>|\{[^}]*\}|\[[^\]]*\]", "*", host)        # <your-account>.x.com
    if not re.fullmatch(r"[a-z0-9*._-]+", host) or "." not in host:
        return None
    last = host.rsplit(".", 1)[-1]
    if not re.fullmatch(r"[a-z]{2,}", last) or not host.replace("*", "").strip(".-"):
        return None
    return host.strip(".")


def parse_path(target):
    """The path a scope row is limited to ('/docs'), or '' when the row covers the whole host."""
    s = (target or "").strip()
    if len(s) > LONGEST:
        return ""
    if "://" not in s and not re.match(r"^[^/\s]+\.[^/\s]+/", s):
        return ""
    s = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", s)
    path = re.split(r"[?#\s]", s[s.index("/"):] if "/" in s else "")[0]
    path = path.split("*")[0].rstrip("/")
    return path if path.startswith("/") else ""


def _readings(path):
    """Every way a server may read a path: as it is written, and with %70, //, /./, /../, ..; and \\ sorted out."""
    path = re.sub(r"^https?://[^/?#]*", "", path, flags=re.I) or "/"
    out, text = [re.split(r"[?#]", path)[0]], path
    for _ in range(4):
        plain = re.sub(r";[^/]*", "", re.split(r"[?#]", text)[0].replace("\\", "/"))
        parts = []
        for x in plain.split("/"):
            if x == "..":
                parts = parts[:-1]
            elif x not in ("", "."):
                parts.append(x)
        out.append("/" + "/".join(parts))
        text, old = urllib.parse.unquote(text), text
        if text == old:
            break
    return list(dict.fromkeys(out))


def _under(prefix, path):
    return path == prefix or path.startswith(prefix + "/")


def _path_ok(prefix, path):
    """Is the path inside what is allowed? Every reading has to be."""
    return not prefix or path is None or all(_under(prefix, p) for p in _readings(path))


def _path_hit(prefix, path):
    """Is the path inside what is forbidden? One reading is enough, whatever the case of the letters."""
    if not prefix or path is None:
        return True
    want = [p.lower() for p in _readings(prefix)]
    return any(_under(w, p.lower()) for w in want for p in _readings(path))


MOST_ROWS = 2000


def host_rows(value):
    """A list of hosts as it is stored. Raises ValueError rather than guess: a row that is lost here could be an exception."""
    if isinstance(value, str):
        value = value.splitlines()
    if not isinstance(value, (list, tuple)) or not all(isinstance(x, str) for x in value):
        raise ValueError("Hosts must be given as a list of texts. Nothing was changed.")
    rows = [x.strip() for x in value if x.strip()]
    if any(len(x) > LONGEST for x in rows):
        raise ValueError("A host may have at most %d characters. Nothing was changed." % LONGEST)
    if len(rows) > MOST_ROWS:
        raise ValueError("At most %d hosts in one list. Nothing was changed." % MOST_ROWS)
    return rows


_REQUEST = re.compile(r"^[^\w]*[A-Za-z][\w-]{0,30}[ \t]+(\S+)[ \t]+HTTP/\d", re.I)
_NAMES_HOST = re.compile(r"^[^\w]*(?:(?:x-[\w-]*)?host|authority|x-forwarded-server|forwarded)[^\w:]*:(.*)$", re.I)
_NAMES_PATH = re.compile(r"^[^\w]*(?:x-original-ur[il]|x-rewrite-ur[il]|path)[^\w:]*:\s*(\S+)", re.I)


def too_open(pattern):
    """'*.com' or '*.co.uk' in a program's list would put everybody's sites in scope."""
    if not pattern.startswith("*"):
        return False
    rest = pattern.lstrip("*.")
    return "." not in rest.strip("*") or bool(SHARED_SUFFIX.fullmatch(rest))


def _regex(pattern):
    return re.compile("^" + re.escape(pattern).replace(r"\*", "[a-z0-9.-]*") + r"\Z")


def describe(pattern, path=""):
    if pattern is None:
        return "Not used, because it is not a web host"
    if too_open(pattern):
        return "Not used, because it would open everybody's sites. Add the program's own hosts yourself"
    tail = ", only under " + path if path else ""
    if pattern.startswith("*.") and "*" not in pattern[2:]:
        return "Every host under " + pattern[2:] + tail
    if "*" in pattern:
        return "Hosts that match " + pattern + tail
    return "Only the host " + pattern + tail


class Blocked(Exception):
    """The gate said no (out of scope, rules not confirmed, paused)."""


# What belongs to one program and must never follow along to the next.
PER_PROGRAM = {"include": [], "exclude": [], "marker": "", "rate": 5.0, "pace_per": "program", "passthrough": [], "strict": False, "allow": []}


# What an assistant may do on its own. The user ticks these under Scope and rules.
AI_RIGHTS = {"scope": True, "rules": True, "rate": False, "resume": False}
AI_NAMES = {"scope": "change the scope", "rules": "confirm the rules", "rate": "raise the speed limit", "resume": "resume the traffic"}
SHARED_SUFFIX = re.compile(r"(co|com|net|org|gov|gob|gouv|ac|edu|or|ne|go)\.[a-z]{2}")


def too_wide(pattern):
    """'*.com' or '*shop*.se' would open half the internet: an assistant may only add a host, or everything under one domain."""
    if "*" not in pattern:
        return False
    base = pattern[2:] if pattern.startswith("*.") else ""
    return "*" in base or "." not in base or bool(SHARED_SUFFIX.fullmatch(base))


class Gate:
    QUESTION = 3000          # characters of a question to the user

    def __init__(self, path=None, pace_path=None):
        self.path, self.lock = path, threading.RLock()
        self.d = {"active": None, "rows": [], "include": [], "exclude": [], "marker": "",
                  "rate": 5.0, "pace_per": "program", "rules_read": False, "paused": False, "passthrough": [], "strict": False, "allow": [], "saved": {},
                  "ai": dict(AI_RIGHTS), "ai_log": [], "ai_ask": [], "rules_by": None}
        self.pacer = Pacer(pace_path)
        self.free = threading.local()            # .on while a call from an agent in YOLO mode is handled
        self._yes = {}                           # calls the user has said yes to, until they are used
        self._busy, self.closing = 0, False      # history being rewritten / Shrike shutting down
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    self.d.update(json.load(f))
            except (OSError, ValueError):
                pass
        ai = self.d.get("ai") if isinstance(self.d.get("ai"), dict) else {}
        self.d["ai"] = {k: ai.get(k, v) is True for k, v in AI_RIGHTS.items()}
        self._compile()

    def _compile(self):
        rules = [(parse_target(r["target"], r.get("type", "")), parse_path(r["target"])) for r in self.d["rows"]]
        rules += [(parse_target(x), parse_path(x)) for x in self.d["include"]]
        self._in = [(_regex(p), path) for p, path in rules if p and not too_open(p)]
        self._allow = [_regex(p) for p in (parse_target(x) for x in self.d.get("allow") or []) if p]
        self._out = [(_regex(p), parse_path(x)) for p, x in ((parse_target(x), x) for x in self.d["exclude"]) if p]

    def _save(self):
        self._compile()
        if self.path:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.d, f, indent=2, ensure_ascii=False)
            os.replace(tmp, self.path)

    # -- questions --------------------------------------------------------
    @property
    def paused(self):
        return self.d["paused"] or self.closing

    @property
    def busy(self):
        return "The database is being compacted. Wait until it is done, so that no request goes out without being saved." if self._busy else ""

    def set_busy(self, on):
        """While the history file is rewritten no tool may send: the request could not be recorded. Counted, because
        two jobs can overlap."""
        with self.lock:
            self._busy = max(0, self._busy + (1 if on else -1))

    @property
    def marker(self):
        return self.d["marker"]

    @property
    def passthrough(self):
        """Hosts the proxy hands on untouched: no TLS opened, nothing recorded, no pace. Empty by default."""
        return [h for h in self.d.get("passthrough") or [] if isinstance(h, str) and PASS_HOST.fullmatch(h)
                and not any(r.match(h) for r, _ in self._out)]

    def patterns(self):
        """The host patterns in scope, as text."""
        found = [parse_target(r["target"], r.get("type", "")) for r in self.d["rows"]] + [parse_target(x) for x in self.d["include"]]
        return [p for p in found if p and not too_open(p)]

    def defined(self):
        return bool(self._in)

    def in_scope(self, host, path=None):
        """path=None asks about the host alone; with a path, rows limited to a path are honoured."""
        host = (host or "").lower().strip(".")
        with self.lock:
            # asked about the host alone, only an exception for the whole host counts
            if any(r.match(host) and (not p if path is None else _path_hit(p, path)) for r, p in self._out):
                return False
            return any(r.match(host) and _path_ok(p, path) for r, p in self._in)

    def allowed(self, host):
        """Third-party hosts you let the browser reach in strict mode (sign-in, script hosts). Never open to tools."""
        host = (host or "").lower().strip(".")
        with self.lock:
            return any(r.match(host) for r in self._allow)

    def excluded(self, host, path=None):
        """On your never-touch list. The proxy refuses these whatever the other settings say."""
        host = (host or "").lower().strip(".")
        with self.lock:
            return any(r.match(host) and _path_hit(p, path or "/") for r, p in self._out)

    def names_excluded(self, names, path=None):
        """The first of these Host headers that points to a site on your never-touch list, or ''. On a shared server it is the
        Host header, and not the connection, that decides which site answers."""
        for v in names:
            name = re.sub(r":\d*$", "", re.sub(r"(?i)^\s*host=|[\"'\x00-\x20]", "", str(v or "")).lower().rsplit("@", 1)[-1]).strip(".")
            if name and self.excluded(name, path):
                return name
        return ""

    def _strict(self):
        return bool(self.d.get("strict")) and (self.defined() or bool(self.d.get("active")))

    def connect_block(self, host):
        """The same question before any connection is opened, when only the host is known."""
        h = (host or "").lower().strip(".")
        with self.lock:
            whole = any(r.match(h) and not p for r, p in self._out)
        if whole:
            return "%s is on the list of exceptions that must never be touched." % h
        if self._strict() and not self.in_scope(h) and h not in self.passthrough and not self.allowed(h):
            return "%s is out of scope, and strict mode is on." % h
        return ""

    def browser_block(self, host, path=None):
        """Why the proxy must not let the test browser reach this, or ''."""
        if self.excluded(host, path):
            return "%s is on the list of exceptions that must never be touched." % host
        if self._strict() and not self.in_scope(host, path) and not self.allowed(host):
            return "%s is out of scope, and strict mode is on." % host
        return ""

    def record(self, host, path=None):
        """Should the proxy save this traffic? Everything, until a scope is chosen."""
        return self.in_scope(host, path) if self.defined() else True

    def permit_tool(self, host, path=None):
        """May an active tool send this? Returns (ok, reason)."""
        if self.paused:
            return False, "All traffic is paused."
        if self.busy:
            return False, self.busy
        if not self.defined():
            return False, "No scope is chosen. Choose a program under Scope and rules."
        if not self.d["rules_read"]:
            return False, "First confirm that you have read the program's rules."
        if not self.in_scope(host, path):
            if path is not None and self.in_scope(host):
                return False, "That path on %s is out of scope." % host
            return False, "%s is out of scope." % host
        return True, ""

    def pace_key(self, host):
        """What the limit counts: the whole program, or one host at a time."""
        a = self.d.get("active") or {}
        name = "%s:%s" % (a.get("platform", ""), a.get("pid", "")) if a else "egna"
        return name + ("|" + (host or "").lower() if self.d.get("pace_per") == "host" else "")

    def rate(self, browser=False):
        rate = float(self.d["rate"])
        if browser and self.d.get("browser_rate"):          # optional in scope.json: only ever slower than the limit
            try:
                rate = min(rate, float(self.d["browser_rate"]))
            except (TypeError, ValueError):
                pass
        return min(max(rate, 0.1), 100.0)

    def wait(self, host, count=1):
        """Blocks just long enough to keep under the program's limit, together with the browser and other sessions."""
        key = self.pace_key(host)
        stop = lambda: self.paused or bool(self.busy) or self.pace_key(host) != key or not self.in_scope(host)
        if not self.pacer.wait(key, self.rate(), count, stop):
            raise Blocked("All traffic is paused." if self.paused else self.busy or "The program or the scope changed while the request was waiting, so it was not sent.")

    def sent(self, host, count=1):
        self.pacer.sent(self.pace_key(host), self.rate(), count)

    async def wait_async(self, host):
        """False if the request must not go after all: paused, or another program was chosen while it waited."""
        key = self.pace_key(host)
        return await self.pacer.wait_async(key, self.rate(browser=True), stop=lambda: self.paused or self.pace_key(host) != key)

    def explain(self, text):
        host = parse_target(text)
        if not host or "*" in host:
            return {"host": "", "in_scope": False, "why": "That does not look like an address or a host."}
        if not self.defined():
            return {"host": host, "in_scope": False, "why": "No scope is chosen yet."}
        path = parse_path(text) or ("/" if "/" in re.sub(r"^[a-z]+://", "", text.strip().lower()) else None)
        if any(r.match(host) and (not p if path is None else _path_hit(p, path)) for r, p in self._out):
            return {"host": host, "in_scope": False, "why": "Is in your exceptions."}
        ok = self.in_scope(host, path)
        why = "Matches a scope entry." if ok else "The host is in scope, but not that path." if self.in_scope(host) and path else "Matches no scope entry."
        return {"host": host, "in_scope": ok, "why": why}

    # -- changes ----------------------------------------------------------
    def _store_settings(self):
        a = self.d.get("active")
        if a:
            self.d.setdefault("saved", {})["%s:%s" % (a["platform"], a["pid"])] = {k: self.d.get(k, v) for k, v in PER_PROGRAM.items()}

    def activate(self, platform, pid, name, url, rows):
        """Chooses a program. Marker, pace, extra hosts and exceptions belong to a program: they are put away with
        the old one and brought back if you return to it. The rules must be confirmed again every time."""
        with self.lock:
            old, key = self.d.get("active"), "%s:%s" % (platform, pid)
            same = bool(old) and "%s:%s" % (old["platform"], old["pid"]) == key
            if not same:
                self._store_settings()
                back = self.d.get("saved", {}).get(key)
                self.d.pop("browser_rate", None)
                self.d.update(json.loads(json.dumps(dict(PER_PROGRAM, **(back or {})))))
                self.d["switch_note"] = (
                    "Switched from %s to %s. " % (old["name"], name) if old else "Chose %s. " % name) + (
                    "The program's own settings from last time are back." if back else
                    "Marker, speed limit, your additions and exceptions are cleared. Fill in the new program's.")
            self.d["ai_ask"] = []            # a question belongs to the scope it was asked about
            self.d.update(active={"platform": platform, "pid": pid, "name": name, "url": url, "at": time.time()},
                          rows=[{"target": t, "type": k} for t, k in rows], rules_read=False, rules_by=None)
            self._save()

    def clear(self):
        with self.lock:
            self._store_settings()
            self.d.update(json.loads(json.dumps(PER_PROGRAM)))
            self.d.pop("browser_rate", None)
            self.d.update(active=None, rows=[], rules_read=False, rules_by=None, switch_note="", ai_ask=[])
            self._save()

    def update(self, data):
        for key in ("include", "exclude", "allow"):              # before anything is changed
            if key in data:
                host_rows(data[key])
        with self.lock:
            for key in ("include", "exclude", "allow"):
                if key in data:
                    self.d[key] = host_rows(data[key])
            if "marker" in data:
                self.d["marker"] = str(data["marker"]).strip()[:200]
            if "passthrough" in data:
                hosts = [str(x).strip().lower().strip(".") for x in data["passthrough"] or []]
                self.d["passthrough"] = [h for h in dict.fromkeys(hosts) if PASS_HOST.fullmatch(h)][:20]
            if data.get("pace_per") in ("program", "host"):
                self.d["pace_per"] = data["pace_per"]
            if "rate" in data:
                try:
                    rate = float(data["rate"])
                    if rate == rate:                          # not NaN
                        self.d["rate"] = min(max(rate, 0.1), 100.0)
                except (TypeError, ValueError):
                    pass
            if "strict" in data:
                self.d["strict"] = bool(data["strict"])
            if "rules_read" in data:
                self.d["rules_read"] = bool(data["rules_read"])
                if not self.d["rules_read"]:
                    self.d["rules_by"] = None
                self.d["ai_ask"] = [x for x in self.d.get("ai_ask") or [] if x["kind"] != "rules" or not self.d["rules_read"]]
            if isinstance(data.get("ai"), dict):
                self.d["ai"].update({k: v is True for k, v in data["ai"].items() if k in AI_RIGHTS})
            if "paused" in data:
                self.d["paused"] = bool(data["paused"])
            self._save()

    # -- the assistant ----------------------------------------------------
    def ai_free(self):
        return bool(getattr(self.free, "on", False))

    def ai_may(self, right):
        if self.ai_free():
            return
        if not self.d["ai"].get(right):
            raise ValueError("An assistant may not %s here. The user decides that under Scope and rules in Shrike." % AI_NAMES[right])

    def ai_note(self, text):
        """Every change an assistant makes is written down where the user sees it."""
        with self.lock:
            self.d["ai_log"] = (list(self.d.get("ai_log") or []) + [{"at": time.time(), "text": text[:600]}])[-40:]
            self._save()

    def _listed(self, pattern, path):
        """Does the program's own list (from the radar) already cover this whole pattern?"""
        for r in self.d["rows"]:
            p, rp = parse_target(r["target"], r.get("type", "")), parse_path(r["target"])
            if not p or (rp and not _path_ok(rp, path or "/")):
                continue
            if p == pattern or "*" not in pattern and _regex(p).match(pattern) or \
                    p.startswith("*.") and "*" not in p[2:] and pattern.startswith("*.") and pattern.endswith(p[1:]):
                return True
        return False

    def aims_at_excluded(self, host, text):
        """What in a request, as it is written, points to your never-touch list, or ''. Looks at every line and not only at the
        real headers: a raw request can hold a whole address in its first line, a second request in its body, or a header
        that names another host or path (X-Forwarded-Host, X-Original-URL)."""
        hosts, paths = [host], ["/"]
        for t in {text, urllib.parse.unquote(text)}:
            for line in re.split(r"[\r\n]+", t):
                m = _REQUEST.match(line)
                if m:
                    where = m.group(1)
                    u = re.match(r"(?i)[a-z][a-z0-9+.-]*:/+([^/?#]*)(.*)", where) or re.match(r"//([^/?#]*)(.*)", where)
                    if u:
                        hosts.append(u.group(1))
                    paths += [where] + ([u.group(2) or "/"] if u else [])
                    if not u and not where.startswith("/"):
                        hosts.append(where)                       # CONNECT host:443
                m = _NAMES_HOST.match(line)
                if m:
                    hosts += re.split(r"[\s,;]+", m.group(1))
                m = _NAMES_PATH.match(line)
                if m:
                    paths.append(re.sub(r"(?i)^[a-z]+://[^/]*", "", m.group(1)) or "/")
        hosts, paths = list(dict.fromkeys(hosts)), list(dict.fromkeys(paths))
        if len(hosts) * len(paths) > 5000:
            return "more hosts and paths than can be checked"
        for p in paths:
            name = self.names_excluded(hosts, p)
            if name:
                return name + (p.split("?")[0][:80] if p != "/" else "")
        return ""

    def covered(self, x):
        """Is this host already in the program's own list?"""
        p = parse_target(x)
        return bool(p) and self._listed(p, parse_path(x))

    def _ask(self, kind, text, why, change):
        """Puts a question to the user. The same question is only asked once. YOLO mode answers one kind: a new marker."""
        if self.ai_free() and kind == "marker":
            self._apply(kind, change)
            self.ai_note("Done in YOLO mode, without asking: " + text)
            return 0
        asks = self.d.setdefault("ai_ask", [])
        same = next((x for x in asks if x["kind"] == kind and x["change"] == change), None)
        if same:
            return same["id"]
        n = max([x["id"] for x in asks] or [int(time.time()) % 100000000]) + 1
        self.d["ai_ask"] = (asks + [{"id": n, "at": time.time(), "kind": kind, "text": text[:self.QUESTION], "why": why[:600], "change": change}])[-20:]
        self._save()
        return n

    def ask_send(self, text, mark, kind="send"):
        with self.lock:
            return self._ask(kind, text, "", {"mark": mark})

    def waiting(self, ask_id):
        with self.lock:
            return any(x["id"] == ask_id for x in self.d.get("ai_ask") or [])

    def take_yes(self, mark, keep):
        """Uses up the user's yes to one call."""
        with self.lock:
            return time.time() - self._yes.pop(mark, 0) < keep

    def answer(self, ask_id, yes):
        """The user's answer to a question from an assistant. Never reachable through the assistant's tools."""
        with self.lock:
            x = next((x for x in self.d.get("ai_ask") or [] if x["id"] == int(ask_id or 0)), None)
            if not x:
                raise ValueError("The question is gone. The program may have been switched since it was asked.")
            self.d["ai_ask"] = [y for y in self.d["ai_ask"] if y is not x]
            if yes:
                self._apply(x["kind"], x["change"], ok=True)
            self.ai_note(("You said yes: " if yes else "You said no: ") + x["text"])

    def _apply(self, kind, c, ok=False):
        if kind in ("send", "delete", "change"):
            self._yes[c["mark"]] = time.time()
        elif kind == "rules":
            self.d["rules_by"] = dict({"at": time.time(), "summary": c["summary"]}, **({"ok": True} if ok else {}))
            self.update(dict({"rules_read": True}, **({"rate": min(c["rate"], float(self.d["rate"]))} if c.get("rate") else {})))
        elif kind == "marker":
            self.update({"marker": c["marker"]})
        else:
            self.update({c["key"]: list(dict.fromkeys(list(self.d.get(c["key"]) or []) + c["hosts"]))})

    def ai_change(self, a):
        """Scope changes from an assistant. Returns (what changed, what waits for the user's yes).
        A host the program's own list does not cover, a third-party host for strict mode, and changing or emptying a
        marker that is set all wait. Never possible: taking away an exception, turning strict mode off, sending hosts past
        the proxy, or a wildcard wider than one domain."""
        def rows(key):
            v = a.get(key) or []
            v = v if isinstance(v, list) else re.split(r"[\s,]+", str(v))
            return [str(x).strip() for x in v if str(x).strip()][:100]
        add, remove, exclude, allow, unallow = (rows(k) for k in ("add", "remove", "exclude", "allow", "disallow"))
        with self.lock:
            self.ai_may("scope")
            for x in add + exclude + allow:
                p = parse_target(x)
                if not p:
                    raise ValueError("%s cannot be read as a host. Nothing was changed." % x)
                if x not in exclude and too_wide(p):
                    raise ValueError("%s is too broad. Enter a host, or *.example.com. Nothing was changed." % x)
            gone = [x for x in remove if x not in self.d["include"]]
            if gone:
                raise ValueError("%s is not among the user's additions. The program's own entries are not removed: use exclude. Nothing was changed." % ", ".join(gone))
            if a.get("strict") is False and self.d["strict"]:
                raise ValueError("Only the user turns off strict mode. Nothing was changed.")
            rate = None
            if a.get("rate") is not None:
                try:
                    rate = float(a["rate"])
                except (TypeError, ValueError):
                    rate = 0
                if not 0.1 <= rate <= 100:
                    raise ValueError("The speed limit must be a number between 0.1 and 100. Nothing was changed.")
                if rate > float(self.d["rate"]):
                    self.ai_may("rate")
            why = str(a.get("why") or "").strip()
            new, said, wait = {}, [], []
            for key, wanted, text in (("include", add, "Add to scope: "), ("allow", allow, "Allow out of scope in strict mode: ")):
                fresh = [x for x in dict.fromkeys(wanted) if x not in (self.d.get(key) or [])]
                ask = [x for x in fresh if key == "allow" or not self._listed(parse_target(x), parse_path(x))]
                if ask:
                    self._ask("hosts", text + ", ".join(ask), why, {"key": key, "hosts": ask})
                    wait.append(text + ", ".join(ask))
            add, allow = [], []              # what the program lists is in scope already, the rest waits
            mark = None if a.get("marker") is None else str(a["marker"]).strip()[:200]
            if mark is not None and mark != self.d["marker"] and self.d["marker"]:
                text = "Change the marker from %s to %s" % (self.d["marker"], mark or "(empty)")
                self._ask("marker", text, why, {"marker": mark})
                (said if self.ai_free() else wait).append(text)
                mark = None
            for key, plus, minus, label, unlabel in (("include", add, remove, "Added to scope: ", "Removed additions: "),
                                                     ("exclude", exclude, [], "Added exceptions: ", ""),
                                                     ("allow", allow, unallow, "Allowed out of scope in strict mode: ", "Removed allowed hosts: ")):
                now = list(self.d.get(key) or [])
                plus, minus = [x for x in dict.fromkeys(plus) if x not in now], [x for x in minus if x in now]
                if plus or minus:
                    new[key] = [x for x in now if x not in minus] + plus
                    said += ([label + ", ".join(plus)] if plus else []) + ([unlabel + ", ".join(minus)] if minus else [])
            if a.get("strict") is True and not self.d["strict"]:
                new["strict"] = True
                said.append("Turned on strict mode")
            if mark and mark != self.d["marker"]:
                new["marker"] = mark
                said.append("Set the marker to %s" % mark)
            if rate is not None and rate != float(self.d["rate"]):
                new["rate"] = rate
                said.append("Changed the speed limit from %g to %g per second" % (self.d["rate"], rate))
            if new:
                self.update(new)
                self.ai_note(". ".join(said) + "." + (" Reason: " + why if why else ""))
            return said, wait

    def ai_rules(self, summary, max_rate=None, quotes=(), page=()):
        """An assistant confirms that it has read the program's rules, and writes down what they say. Two word-for-word
        lines from the page prove it, if Shrike holds a copy of the page (page = its lines). Without a copy the user
        gets the summary and the lines, and answers. Returns True if confirmed, False if it waits."""
        with self.lock:
            self.ai_may("rules")
            if not self.defined():
                raise ValueError("No scope is chosen.")
            summary = " ".join(str(summary or "").split())
            if len(summary) < 40:
                raise ValueError("Read the program page and sum up the rules in summary: forbidden tests, exceptions, marker and speed limit.")
            flat = lambda x: " ".join(re.sub(r"[\W_]+", " ", str(x)).lower().split())
            quotes = quotes if isinstance(quotes, (list, tuple)) else [quotes]
            quotes = list(dict.fromkeys(" ".join(str(x).split())[:400] for x in quotes if len(flat(x)) >= 25))[:8]
            if len(quotes) < 2:
                raise ValueError("Include at least two word-for-word sentences from the rules on the program page in quotes, at least 25 characters each.")
            if page:
                held = flat(" ".join(page))
                missing = [x for x in quotes if flat(x) not in held]
                if missing:
                    raise ValueError("This is not in the copy of the program page that Shrike has: \"%s\". Quote word for word. If the copy is old: ask the user to fetch it again under Brief." % missing[0][:160])
            new = {"rules_read": True}
            if max_rate is not None:
                try:
                    limit = float(max_rate)
                except (TypeError, ValueError):
                    limit = 0
                if not limit > 0:
                    raise ValueError("max_per_second must be the program's limit as a number. Leave it out if the program gives none.")
                if limit < float(self.d["rate"]):
                    new["rate"] = max(limit, 0.1)
            if not page:
                self._ask("rules", "Confirm the rules: " + summary[:1200] + " Quotes: " + " / ".join('"%s"' % x[:200] for x in quotes[:3]), "",
                          {"summary": summary[:1500], "rate": new.get("rate")})
                return False
            self.d["rules_by"] = {"at": time.time(), "summary": summary[:1500]}
            self.update(new)
            self.ai_note("Confirmed the rules: " + summary + (" The speed limit was lowered to %g per second." % new["rate"] if "rate" in new else ""))
            return True

    def view(self):
        with self.lock:
            d = {k: v for k, v in self.d.items() if k != "saved"}
            d["rows"] = [dict(r, means=describe(parse_target(r["target"], r.get("type", "")), parse_path(r["target"])))
                         for r in self.d["rows"]]
            d["bad_include"] = [x for x in self.d["include"] if not parse_target(x)]
            d["bad_exclude"] = [x for x in self.d["exclude"] if not parse_target(x)]
            d["bad_exclude"] += [x for x in self.d.get("allow") or [] if not parse_target(x)]
            d["defined"] = self.defined()
            return d

"""Passive checks: reads stored answers and notes things worth a look. Nothing is sent.

These are observations, not findings. Many bug bounty programs do not accept them on their own
(missing headers, cookie flags, version banners), so read the program's exclusions first."""
import re
import urllib.parse

SCHEMA = """
CREATE TABLE IF NOT EXISTS observations(
  id INTEGER PRIMARY KEY AUTOINCREMENT, rule TEXT, level TEXT, host TEXT, place TEXT, detail TEXT, flow_id INT,
  UNIQUE(rule, host, place, detail));
"""
SECRETS = [
    ("AWS key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("Stripe key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
]
TRACE = re.compile(r"Traceback \(most recent call last\)|\bat [\w.$]+\([\w$]+\.java:\d+\)|Stack trace:|"
                   r"\b(?:Fatal error|Warning|Notice): .{0,80} in /[\w/.-]+\.php on line \d+|"
                   r"System\.\w+Exception|ORA-\d{5}|You have an error in your SQL syntax", re.I)
LISTENER = re.compile(r"""addEventListener\(\s*["']message["']""")
SENDER_CHECK = re.compile(r"\.origin\b|\.source\b|isTrusted|allowedOrigins?|trustedOrigins?", re.I)
TO_ANYONE = re.compile(r"""\.postMessage\([^;]{1,400}?,\s*["']\*["']\s*[,)]""")
SOURCEMAP = re.compile(r"[#@]\s*sourceMappingURL=(?!data:)(\S{1,200})")
LIMIT = re.compile(r'"([A-Za-z_]{0,30}(?:limit|quota|remaining|redemptions?|max[A-Z_][A-Za-z_]{0,20}|seats|usage)[A-Za-z_]{0,12})"\s*:\s*(-?\d{1,12})\b')
RULES_VERSION = "3"      # raise it when checks are added: stored traffic is then read again from the start
PRIVATE_IP = re.compile(r"(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?![\d.])")
VERSION = re.compile(r"\d+\.\d+")


def _mask(s):
    return s[:6] + "…" + s[-3:] if len(s) > 12 else s


def _hide(s):
    """A piece of code to show, without any key that happens to stand in it."""
    for _, rx in SECRETS:
        s = rx.sub(lambda m: _mask(m.group(0)), s)
    return s


def check(f):
    """All observations for one stored exchange, as (rule, level, place, detail)."""
    if f["status"] is None:
        return []
    out = []
    add = lambda rule, level, place, detail: out.append((rule, level, place, detail))
    h = {}
    for k, v in f["resp_headers"]:
        h.setdefault(k.lower(), []).append(v)
    one = lambda k: (h.get(k) or [""])[0]
    path = f["path"].split("?")[0]
    html = "html" in (f["mime"] or "")
    text = "" if f["resp_body"]["binary"] else f["resp_body"]["text"]

    if html and 200 <= f["status"] < 300:
        csp = one("content-security-policy")
        if not csp:
            add("No Content-Security-Policy", "info", path, "HTML page without a CSP.")
        if not one("x-frame-options") and "frame-ancestors" not in csp:
            add("Can be framed", "info", path, "Neither X-Frame-Options nor frame-ancestors.")
        if f["scheme"] == "https" and not one("strict-transport-security"):
            add("No HSTS", "info", "the whole host", "No Strict-Transport-Security on an HTTPS page.")
    if text and one("x-content-type-options").lower() != "nosniff" and (html or "javascript" in (f["mime"] or "")):
        add("No nosniff", "info", "the whole host", "X-Content-Type-Options: nosniff is missing.")

    for c in h.get("set-cookie", []):
        name, low = c.split("=", 1)[0].strip(), c.lower()
        missing = [flag for flag, key in (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite")) if key not in low]
        if missing:
            add("Cookie without protection flags", "low" if "HttpOnly" in missing or "Secure" in missing else "info", "cookie " + name,
                "Missing " + ", ".join(missing) + ".")

    acao, creds = one("access-control-allow-origin"), one("access-control-allow-credentials").lower() == "true"
    origin = next((v for k, v in f["req_headers"] if k.lower() == "origin"), "")
    if acao == "*" and creds:
        add("CORS: star with credentials", "low", path, "Allow-Origin * together with Allow-Credentials true.")
    elif acao and creds and origin and acao == origin and urllib.parse.urlsplit(origin).hostname not in (f["host"], None):
        add("CORS reflects the sender", "medium", path, "The response allows %s with credentials. Try a made-up Origin by hand." % origin)

    for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if VERSION.search(one(k)):
            add("Version number in a header", "info", k, one(k)[:80])

    if text:
        m = TRACE.search(text)
        if m and f["status"] >= 500 or m and not html:
            add("Error output in the response", "low", path, m.group(0)[:90])
        for label, rx in SECRETS:
            m = rx.search(text)
            if m:
                add("Possible secret in the response", "medium", path, "%s: %s" % (label, _mask(m.group(0))))
        js = "javascript" in (f["mime"] or "")
        if js or html:
            for m in list(LISTENER.finditer(text))[:40]:
                near = text[m.start():m.start() + 1500]
                if not SENDER_CHECK.search(near):
                    add("Message listener without a visible sender check", "medium", path, "Character %d: %s" % (m.start(), " ".join(_hide(near[:400])[:140].split())))
            m = TO_ANYONE.search(text)
            if m:
                add("postMessage to anyone (*)", "low", path, "Character %d: %s" % (m.start(), " ".join(_hide(m.group(0))[:140].split())))
            m = SOURCEMAP.search(text[-3000:])
            if m:
                add("Points to a source map", "info", path, m.group(1)[:150])
        if "json" in (f["mime"] or ""):
            names = sorted({m.group(1) for m in LIMIT.finditer(text[:400000])})
            if names:
                add("Limit fields in JSON", "info", re.sub(r"/(\d+|[0-9a-f-]{16,})(?=/|$)", "/{id}", path), ", ".join(names[:12]))
        m = PRIVATE_IP.search(text)
        if m and "javascript" not in (f["mime"] or "") or m and len(text) < 20000:
            add("Internal address in the response", "info", path, m.group(0))
        if html:
            for k, v in urllib.parse.parse_qsl(urllib.parse.urlsplit(f["path"]).query):
                if len(v) >= 6 and not v.isdigit() and v in text:
                    add("Parameter echoed in the page", "info", path, "The value of %s is in the HTML response, unchanged." % k)
                    break
    return out


class Passive:
    def __init__(self, history):
        self.h, self.db = history, history.db
        self.db.executescript(SCHEMA)

    def scan(self, gate=None, limit=3000):
        """Goes through exchanges not looked at before. Returns how many were read and how many new notes that gave."""
        self._meta()
        r = self.db.execute("SELECT value FROM passive_meta WHERE key='last'").fetchone()
        last = int(r[0]) if r else 0
        ids = [x[0] for x in self.db.execute("SELECT id FROM flows WHERE id>? ORDER BY id LIMIT ?", (last, limit))]
        new, seen = 0, set()
        for fid in ids:
            f = self.h.get(fid, full=True)          # the whole stored body: keys often sit far into a large script
            if not f or (gate is not None and gate.defined() and not gate.in_scope(f["host"], f["path"])):
                continue
            mark = (f["host"], f["path"].split("?")[0], f["resp_hash"])
            if f["resp_hash"] and mark in seen:
                continue
            seen.add(mark)
            for rule, level, place, detail in check(f):
                cur = self.db.execute("INSERT OR IGNORE INTO observations(rule,level,host,place,detail,flow_id) VALUES(?,?,?,?,?,?)",
                                      (rule, level, f["host"], place, detail, fid))
                new += cur.rowcount
            self.db.commit()           # one at a time: reading a big script must not keep the database locked
        if ids:
            self.db.execute("INSERT OR REPLACE INTO passive_meta VALUES('last',?)", (str(ids[-1]),))
        self.db.commit()
        left = self.db.execute("SELECT COUNT(*) FROM flows WHERE id>?", (ids[-1] if ids else last,)).fetchone()[0]
        return {"read": len(ids), "new": new, "left": left}

    def _meta(self):
        self.db.execute("CREATE TABLE IF NOT EXISTS passive_meta(key TEXT PRIMARY KEY, value TEXT)")
        v = self.db.execute("SELECT value FROM passive_meta WHERE key='version'").fetchone()
        if not v or v[0] != RULES_VERSION:
            self.db.execute("DELETE FROM passive_meta WHERE key='last'")
            self.db.execute("DELETE FROM observations")          # written again by the new checks, so nothing is listed twice
            self.db.execute("INSERT OR REPLACE INTO passive_meta VALUES('version',?)", (RULES_VERSION,))
            self.db.commit()
        return True

    def reset(self):
        self._meta()
        self.db.execute("DELETE FROM observations")
        self.db.execute("DELETE FROM passive_meta")
        self.db.commit()

    def list(self, host="", in_scope=None):
        sql, args = "SELECT * FROM observations", []
        if host:
            sql, args = sql + " WHERE host=?", [host]
        order = {"medium": 0, "low": 1, "info": 2}
        rows = [dict(r) for r in self.db.execute(sql, args)]
        if in_scope:
            rows = [r for r in rows if in_scope(r["host"])]
        rows.sort(key=lambda r: (order.get(r["level"], 3), r["rule"], r["host"], r["place"]))
        return rows[:2000]

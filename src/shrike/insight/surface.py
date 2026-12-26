"""Function list: every server function, GraphQL operation and API route that stored JavaScript names,
compared with what has actually been called, plus the recorded calls that change something sensitive
and what proof each of them asked for. Reads the history only. Nothing is sent."""
import hashlib
import json
import os
import re
import time
import urllib.parse

from ..radar.service import DATA
from .recon import PATH, SKIP_EXT
from .sitemap import shape

SEEN_FILE = os.path.join(DATA, "surface_seen.json")   # what was already listed, per program (survives history cleaning)
MAX_BUNDLE = 5 * 1024 * 1024
MAX_TOTAL = 80 * 1024 * 1024
MAX_BUNDLES = 400
MAX_ITEMS = 6000

ACTION = re.compile(r"""createServerReference\)?\(\s*["']([0-9a-f]{40,44})["']([^()]{0,240})\)""")
ACTION_NAME = re.compile(r"""["']([A-Za-z_$][\w$]{1,60})["']\s*$""")
GQL = re.compile(r"\b(mutation|query|subscription)\s+([A-Za-z_][A-Za-z0-9_]{2,80})\s*[({]")
OPNAME = re.compile(r"""["']?operationName["']?\s*:\s*["']([A-Za-z_][A-Za-z0-9_]{2,80})["']""")
API_HINT = re.compile(r"(^|/)(api|apis|rest|rpc|graphql|gql|internal|private|admin|oauth2?|auth|v\d{1,2}|ajax|services?|webhooks?)(/|$)", re.I)
TEMPLATE = re.compile(r"^(:[A-Za-z_]\w*|\{[A-Za-z_]\w*\}|\$\{?[A-Za-z_][\w.]*\}?|\$)$")
KIND_ORDER = {"action": 0, "mutation": 1, "subscription": 2, "query": 3, "path": 4, "route": 5}

TOPICS = [
    ("email", re.compile(r"e-?mail", re.I)),
    ("phone", re.compile(r"phone|msisdn|sms", re.I)),
    ("password", re.compile(r"passw|pwd", re.I)),
    ("two-factor", re.compile(r"2fa|mfa|otp|totp|two.?factor|authenticator|backup.?code", re.I)),
    ("recovery", re.compile(r"recover|reset|forgot", re.I)),
    ("switching account", re.compile(r"imperson|switch.?user|change.?user|login.?as|act.?as|sudo", re.I)),
    ("role and access", re.compile(r"role|permission|invit|member|owner|access", re.I)),
    ("keys", re.compile(r"api.?key|token|secret|webhook", re.I)),
]
PROOF = re.compile(r"current.?pass|old.?pass|passw|pwd|otp|totp|^code$|verif|confirm|csrf|xsrf|challenge|captcha|re.?auth|nonce", re.I)

_cache = {"stamp": None, "data": None}


def _program(gate):
    active = (gate.d.get("active") or {}) if gate is not None else {}
    return str(active.get("name") or "general")


def _in_scope(gate, host):
    return gate is None or not gate.defined() or gate.in_scope(host)


def _seen_all():
    try:
        with open(SEEN_FILE, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _key(it):
    return "%s|%s|%s" % (it["kind"], it["host"], it["value"])


# ---- what the scripts name ----------------------------------------------------
def _from_text(text):
    """(kind, value, name) for everything one script names."""
    out = set()
    for m in ACTION.finditer(text):
        name = ACTION_NAME.search(m.group(2))
        out.add(("action", m.group(1), name.group(1) if name else ""))
    for m in GQL.finditer(text):
        out.add((m.group(1), m.group(2), m.group(2)))
    for p in PATH.findall(text):
        p = p.split("?")[0]
        if len(p) < 4 or len(p) > 160 or p.startswith("//") or SKIP_EXT.search(p) or not re.search(r"[A-Za-z]{2}", p):
            continue
        segs = [s for s in p.split("/") if s]
        templated = any(TEMPLATE.match(s) for s in segs)
        if API_HINT.search(p):
            out.add(("path", p.rstrip("/") or "/", ""))
        elif templated and len(segs) >= 2:
            out.add(("route", p.rstrip("/"), ""))
    return out


EXTRACT_VERSION = 1      # raise it when _from_text changes: cached lists are then made again
CACHE = "CREATE TABLE IF NOT EXISTS surface_cache(hash BLOB PRIMARY KEY, version INT, items TEXT)"


def _names(history, r):
    """Everything one stored script names. The answer is kept per script content, so each is read once, ever."""
    h = r["resp_hash"]
    raw = None
    if not h:
        raw = history.resp_bytes(r["id"])
        h = hashlib.sha256(raw).digest()
    hit = history.db.execute("SELECT items FROM surface_cache WHERE hash=? AND version=?", (h, EXTRACT_VERSION)).fetchone()
    if hit:
        return h, [tuple(x) for x in json.loads(hit[0])], 0
    raw = (history.resp_bytes(r["id"]) if raw is None else raw)[:MAX_BUNDLE]
    names = [] if not raw or b"\x00" in raw[:2000] else sorted(_from_text(raw.decode("utf-8", "replace")))
    history.db.execute("INSERT OR REPLACE INTO surface_cache VALUES(?,?,?)", (h, EXTRACT_VERSION, json.dumps(names)))
    history.db.commit()
    return h, names, len(raw)


def _items(history, gate, progress=None):
    """Names from every version of every in-scope script. The current list holds those the newest copy of a script
    still names; first_seen is when a name turned up in any recorded version, so what a release added stands out."""
    history.db.execute(CACHE)
    rows = [r for r in history.db.execute(
        "SELECT id, ts, host, path, resp_hash, resp_len FROM flows WHERE status BETWEEN 200 AND 299 AND mime LIKE '%javascript%' "
        "AND resp_len > 200 ORDER BY id DESC LIMIT 60000") if _in_scope(gate, r["host"])]
    first, newest, seen_paths, start = {}, set(), set(), {}
    versions = {}
    for r in rows:                                    # newest first
        key = (r["host"], r["path"].split("?")[0])
        if key not in seen_paths and len(newest) < MAX_BUNDLES:
            newest.add(r["id"])
        seen_paths.add(key)
        start[r["host"]] = r["ts"]
        versions[(r["host"], r["resp_hash"] or r["id"])] = r      # ends as the oldest request for that content
        if r["id"] in newest:
            first.setdefault("n", []).append(r)
    items, read, size = {}, 0, 0
    current = first.get("n", [])
    older = sorted(versions.values(), key=lambda r: -r["id"])[:3000]
    todo, born = current + older, {}
    for n, r in enumerate(todo):
        if progress:
            progress(step="Reading scripts", done=n, total=len(todo))
        h, names, got = _names(history, r)
        size += got
        if n < len(current):
            read += 1
            for kind, value, name in names:
                k = (kind, r["host"], value)
                if k not in items and len(items) < MAX_ITEMS:
                    items[k] = {"kind": kind, "host": r["host"], "value": value, "name": name, "source": r["id"]}
                elif k in items and name and not items[k]["name"]:
                    items[k]["name"] = name
        for kind, value, _ in names:
            k = (kind, r["host"], value)
            born[k] = min(born.get(k, r["ts"]), r["ts"])
    for k, it in items.items():
        it["first_seen"] = born.get(k, 0)
        it["fresh"] = it["first_seen"] > start.get(it["host"], 0) + 86400      # not there the first day you looked
    return list(items.values()), read, size


# ---- what has been called -------------------------------------------------------
def _stat(d, key, status, fid):
    e = d.setdefault(key, {"count": 0, "statuses": set(), "last": 0})
    e["count"] += 1
    if status is not None:
        e["statuses"].add(status)
    e["last"] = max(e["last"], fid)


def _called(history, gate):
    paths, ops, actions = {}, {}, {}
    for r in history.db.execute("SELECT id, host, path, status FROM flows ORDER BY id DESC LIMIT 200000"):
        if not _in_scope(gate, r["host"]):
            continue
        p = r["path"].split("?")[0].rstrip("/") or "/"
        shaped = shape(p)[0]
        for variant in {p, shaped}:
            segs = variant.split("/")
            for i in range(1, len(segs)):                    # every tail of the path, cut at a slash
                _stat(paths, "/" + "/".join(segs[i:]), r["status"], r["id"])
    for r in history.db.execute(
            "SELECT id, host, status, req_body FROM flows WHERE method='POST' AND req_len BETWEEN 10 AND 400000 AND "
            "(path LIKE '%graphql%' OR path LIKE '%gql%' OR instr(req_body, CAST('operationName' AS BLOB))>0) ORDER BY id DESC LIMIT 20000"):
        if not _in_scope(gate, r["host"]):
            continue
        text = bytes(r["req_body"] or b"").decode("utf-8", "replace")
        for name in set(OPNAME.findall(text)) | {m.group(2) for m in GQL.finditer(text)}:
            _stat(ops, name, r["status"], r["id"])
    for r in history.db.execute(
            "SELECT id, host, status, req_headers FROM flows WHERE instr(lower(req_headers), 'next-action')>0 ORDER BY id DESC LIMIT 20000"):
        if not _in_scope(gate, r["host"]):
            continue
        try:
            for k, v in json.loads(r["req_headers"] or "[]"):
                if k.lower() == "next-action":
                    _stat(actions, v.strip(), r["status"], r["id"])
        except (ValueError, TypeError):
            pass
    return paths, ops, actions


def _path_key(value):
    return "/".join("{id}" if TEMPLATE.match(s) else s for s in value.split("/"))


def _loose(value, paths):
    """A templated path whose parameter is a name and not an id: match segment by segment."""
    segs = value.split("/")
    rx = re.compile("^" + "/".join("[^/]+" if TEMPLATE.match(s) else re.escape(s) for s in segs) + "$")
    best = None
    for p, e in paths.items():
        if p.count("/") == value.count("/") and rx.match(p) and (best is None or e["count"] > best["count"]):
            best = e
    return best


def _attach(items, paths, ops, actions):
    loose_left = 400
    for it in items:
        hit = None
        if it["kind"] == "action":
            hit = actions.get(it["value"])
        elif it["kind"] in ("mutation", "query", "subscription"):
            hit = ops.get(it["value"])
        else:
            hit = paths.get(it["value"]) or paths.get(_path_key(it["value"]))
            if hit is None and loose_left and any(TEMPLATE.match(s) for s in it["value"].split("/")):
                loose_left -= 1
                hit = _loose(it["value"], paths)
        it["called"] = hit["count"] if hit else 0
        it["statuses"] = sorted(hit["statuses"]) if hit else []
        it["last"] = hit["last"] if hit else 0


# ---- recorded calls that change something sensitive -----------------------------
def _keys(data, depth=0, out=None):
    out = set() if out is None else out
    if depth > 3 or len(out) > 80:
        return out
    if isinstance(data, dict):
        for k, v in list(data.items())[:60]:
            out.add(str(k))
            _keys(v, depth + 1, out)
    elif isinstance(data, list):
        for v in data[:10]:
            _keys(v, depth + 1, out)
    return out


def _body_keys(raw):
    raw = bytes(raw or b"")[:60000]
    if not raw or b"\x00" in raw[:2000]:
        return set()
    text = raw.decode("utf-8", "replace")
    if text[:1] in "{[":
        try:
            return _keys(json.loads(text))
        except ValueError:
            return set(re.findall(r'"([A-Za-z_][\w.-]{0,40})"\s*:', text)[:80])
    if "Content-Disposition" in text[:400]:
        return set(re.findall(r'name="([^"]{1,60})"', text)[:60])
    if "=" in text and len(text) < 8000:
        return {k for k, _ in urllib.parse.parse_qsl(text, keep_blank_values=True)[:60]}
    return set()


BODY_TOPICS = [("email", re.compile(r"^(new)?_?e-?mail(address)?$|newemail|contactemail", re.I)),
               ("phone", re.compile(r"^(new)?_?(phone|msisdn|mobile)(number)?$", re.I)),
               ("password", re.compile(r"new_?pass", re.I))]
SIGN_IN = re.compile(r"log-?in|sign-?in|sign-?up|regist|newsletter|contact|/token|subscribe|search|track|event", re.I)
STRONG_PROOF = re.compile(r"current.?pass|old.?pass|passw|pwd|otp|totp|^code$|verification|re.?auth|confirmation.?(code|token)", re.I)


def compare(rows):
    """Topics where one recorded call sent a password or a code and another did not: old form against new function,
    web against app, one API version against the next. A lead to read, not a finding."""
    out = []
    for topic in [t for t, _ in TOPICS]:
        mine = [r for r in rows if topic in r["topics"] and any(isinstance(s, int) and 200 <= s < 400 for s in r["statuses"])]
        strong = [r for r in mine if any(STRONG_PROOF.search(p) for p in r["proof"])]
        bare = [r for r in mine if r not in strong]
        if strong and bare:
            out.append({"topic": topic, "with": strong[:20], "without": bare[:20]})
    return out


def _sensitive(history, gate, action_names):
    rows = {}
    for r in history.db.execute(
            "SELECT id, host, method, path, status, req_headers, req_body FROM flows WHERE method NOT IN ('GET','HEAD','OPTIONS') "
            "ORDER BY id DESC LIMIT 30000"):
        if not _in_scope(gate, r["host"]):
            continue
        try:
            headers = json.loads(r["req_headers"] or "[]")
        except ValueError:
            headers = []
        body = bytes(r["req_body"] or b"")
        text = body[:60000].decode("utf-8", "replace")
        label, via = shape(r["path"])[0], "address"
        action = next((v.strip() for k, v in headers if k.lower() == "next-action"), "")
        ops = set(OPNAME.findall(text)) | {m.group(2) for m in GQL.finditer(text)}
        if action:
            label, via = action_names.get(action) or action[:12] + "…", "server function"
        elif ops:
            label, via = ", ".join(sorted(ops)[:3]), "GraphQL"
        topics = [name for name, rx in TOPICS if rx.search(label)]
        in_body = _body_keys(body)
        if not SIGN_IN.search(label):
            topics += [name for name, rx in BODY_TOPICS if name not in topics and any(rx.search(k) for k in in_body)]
        if not topics:
            continue
        keys = in_body | {k for k, _ in headers if re.search(r"csrf|xsrf|nonce", k, re.I)}
        proof = sorted(k for k in keys if PROOF.search(k))
        key = (r["host"], r["method"], label)
        e = rows.setdefault(key, {"topic": topics[0], "topics": topics, "host": r["host"], "method": r["method"], "label": label,
                                  "via": via, "where": shape(r["path"])[0], "count": 0, "statuses": set(), "proof": set(), "last": r["id"]})
        e["count"] += 1
        e["proof"].update(proof)
        if r["status"] is not None:
            e["statuses"].add(r["status"])
    out = []
    for e in rows.values():
        e["statuses"], e["proof"] = sorted(e["statuses"]), sorted(e["proof"])[:8]
        out.append(e)
    order = {name: i for i, (name, _) in enumerate(TOPICS)}
    out.sort(key=lambda e: (order.get(e["topic"], 99), bool(e["proof"]), e["host"], e["label"]))
    return out[:600]


# ---- the report -----------------------------------------------------------------
def report(history, gate=None, fresh=False, progress=None):
    program = _program(gate)
    seen = _seen_all().get(program) or {}
    top = history.db.execute("SELECT COALESCE(MAX(id),0) FROM flows").fetchone()[0]
    stamp = (top, program, seen.get("at"), bool(gate is not None and gate.defined()))
    if not fresh and _cache["stamp"] == stamp and _cache["data"] is not None:
        return _cache["data"]
    items, read, size = _items(history, gate, progress)
    if progress:
        progress(step="Comparing with what has been called", done=0, total=0)
    paths, ops, actions = _called(history, gate)
    _attach(items, paths, ops, actions)
    known = set(seen.get("keys") or [])
    for it in items:
        it["new"] = bool(seen) and _key(it) not in known
    items.sort(key=lambda it: (not it["new"], KIND_ORDER.get(it["kind"], 9), bool(it["called"]), it["host"], it["name"] or it["value"]))
    names = {it["value"]: it["name"] for it in items if it["kind"] == "action" and it["name"]}
    sensitive = _sensitive(history, gate, names)
    data = {"program": program, "scripts": read, "bytes": size, "items": items,
            "sensitive": sensitive, "compare": compare(sensitive), "fresh": sum(1 for it in items if it["fresh"]), "baseline": seen.get("at") or 0,
            "new": sum(1 for it in items if it["new"]), "uncalled": sum(1 for it in items if not it["called"])}
    _cache.update(stamp=stamp, data=data)
    return data


def mark_seen(history, gate=None):
    """Everything listed now counts as known; later scripts that name something else show up as new."""
    data = report(history, gate, fresh=True)
    allseen = _seen_all()
    allseen[data["program"]] = {"at": time.time(), "keys": sorted(_key(it) for it in data["items"])}
    tmp = SEEN_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(allseen, f, ensure_ascii=False)
    os.replace(tmp, SEEN_FILE)
    return report(history, gate, fresh=True)


EMPTY = {"program": "", "scripts": 0, "bytes": 0, "items": [], "sensitive": [], "compare": [], "baseline": 0, "new": 0, "fresh": 0, "uncalled": 0}


def background(open_history, gate, wait=6.0, seen=False):
    """The report without holding anyone up: whatever is ready within a few seconds, else the last one (or an
    empty one) marked building, while the work goes on. Ask again to get the finished list."""
    from .. import jobs
    kind = "surface"
    job = jobs.latest(kind)
    if not (job and job.running):
        def work(j):
            h = open_history()
            try:
                return mark_seen(h, gate) and True if seen else report(h, gate, progress=j.progress) and True
            finally:
                h.close()
        try:
            job = jobs.start(kind, work)
        except RuntimeError:
            job = jobs.latest(kind)
    end = time.time() + wait
    while job.running and time.time() < end:
        time.sleep(0.05)
    data = dict(_cache["data"] or dict(EMPTY, program=_program(gate)))
    if data["program"] != _program(gate):
        data = dict(EMPTY, program=_program(gate))
    data["building"] = job.view(result=False) if job.running else None
    if job.error:
        data["error"] = job.error
    return data

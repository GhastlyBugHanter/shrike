"""Runs an A/B test: each chosen request is sent again as another account, and the answers are judged."""
import difflib
import json
import re
import threading
import urllib.parse

from ..proxy.history import History
from ..repeater import effect, sender
from ..workspace.store import program_key
from .who import NONE
from .accounts import SESSION_NAME, Accounts
from . import session

CHANGING = ("POST", "PUT", "PATCH", "DELETE")
MAX_FLOWS = 200
HIT, HELD, LOOK, VOID, ERR, SKIP, OPEN, UNSURE = "possible", "held", "look", "invalid", "error", "skipped", "open?", "unclear"
JOB = {"running": False, "total": 0, "done": 0, "rows": [], "error": "", "note": "", "stop": False}


def parse_numbers(text):
    """'12, 15-18' -> [12, 15, 16, 17, 18] (order kept, duplicates dropped)."""
    out = []
    for part in (text or "").replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        a, _, b = part.partition("-")
        if not a.strip().isdigit() or (b and not b.strip().isdigit()):
            raise ValueError("Write request numbers as 12, 15-18.")
        lo, hi = int(a), int(b) if b else int(a)
        if hi < lo or hi - lo > 1000:
            raise ValueError("The range %s cannot be used." % part)
        out += [n for n in range(lo, hi + 1) if n not in out]
    return out


VOLATILE = [(re.compile(r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?"), "{tid}"),
            (re.compile(r"\b1[5-9]\d{8}(\d{3})?(\.\d+)?\b"), "{tid}"),
            (re.compile(r"\b(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d\d \w{3} \d{4} [\d:]{8} GMT"), "{tid}"),
            (re.compile(r"(?i)([?&](?:x-amz-[a-z-]+|signature|sig|expires|se|sp|sv|x-goog-[a-z-]+|token)=)[^&\"'\s<>]+"), r"\1{signed}"),
            (re.compile(r'(?i)("(?:request_?id|trace_?id|correlation_?id|error_?id|csrf\w*|nonce)"\s*:\s*")[^"]*"'), r'\1{id}"')]


def even(text):
    """The text without what differs between any two answers: times, request ids, signed addresses."""
    for rx, to in VOLATILE:
        text = rx.sub(to, text)
    return text


def as_account(flow, account, strip, original=None):
    """Request text for a stored flow with every session header removed and the account's put on."""
    headers = [(k, v) for k, v in flow["req_headers"] if k.lower() not in strip and not SESSION_NAME.search(k)]
    headers += [(k, v) for k, v in (account["headers"] if account else [])]
    return sender.raw_from_flow(dict(flow, req_headers=headers), original)


def _similar(a, b):
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a[:20000], b[:20000], autojunk=False).quick_ratio()


PAGING = re.compile(r"^(page|pages|per_?page|page_?(size|number|count|index)|limit|offset|size|total\w*|count|total_?count|skip|took|status|code|version)$", re.I)
SAYS_LITTLE = re.compile(r"^(status|state|message|msg|success|result|type|kind|object|__typename|next|prev|previous|self|first|last|href|url|links?|request_?id|cursor|sort|order|lang|locale)$", re.I)


def _leaves(x, key=""):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from _leaves(v, str(k))
    elif isinstance(x, list):
        for v in x:
            yield from _leaves(v, key)
    else:
        yield key, x


def _json(text):
    if (text or "").lstrip()[:1] in ("{", "[") or (text or "").strip() == "null":
        try:
            return True, json.loads(text)
        except (ValueError, RecursionError):       # nested so deep that it is meant to break something
            pass
    return False, None


def nothing_in(text):
    """An answer that holds no data: [], {}, {"items":[],"total":0}. Two accounts getting that alike proves nothing."""
    ok, d = _json(text)
    if not ok:
        return False

    def bare(x):
        return x in ({}, [], None) or isinstance(x, dict) and any(bare(v) for v in x.values()) or isinstance(x, list) and any(bare(v) for v in x)
    if not bare(d):
        return False
    for key, v in _leaves(d):
        if v is None or v is False or v is True or v == 0 or v == "" or SAYS_LITTLE.match(key):
            continue
        if isinstance(v, (int, float)) and PAGING.match(key):
            continue
        return False
    return True


def _telling(text):
    """Values in the owner's answer that say something about the object: {value: field name}."""
    text = even(text or "")
    ok, d = _json(text)
    out = {}
    if ok:
        for key, v in _leaves(d):
            if isinstance(v, bool) or v is None or SAYS_LITTLE.match(key):
                continue
            s = str(v).strip()
            if "{tid}" not in s and "{id}" not in s and (len(s) >= 4 if isinstance(v, str) else len(s) >= 5):
                out.setdefault(s, key)
    else:
        for s in re.findall(r"(?<![\w.+-])[\w.+-]{1,80}@[\w-]{1,80}\.[\w.-]{1,120}|\b(?=[\w-]{0,80}\d)[\w-]{6,80}\b", text[:300000]):
            out.setdefault(s, "text")
    return out


def leaked(base, test, sent=""):
    """Values from the owner's answer that also stand in the refusal the other account got, except what that account
    sent itself. {value: field name}, empty if it is too little to say anything."""
    text = test["resp_body"]["text"]
    if not text or base["status"] is None or not 200 <= base["status"] < 300:
        return {}
    ok, d = _json(text)
    there = {str(v).strip() for _, v in _leaves(d) if isinstance(v, (str, int, float))} if ok else set()
    sent = urllib.parse.unquote_plus(sent or "")
    hit = {v: k for v, k in _telling(base["resp_body"]["text"]).items()
           if v not in sent and (v in there or (len(v) >= 6 and re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(v), text)))}
    clear = [v for v in hit if len(v) >= 12 or "@" in v or " " in v and len(v) >= 8 or len(v) >= 6 and re.search(r"\d", v)]
    return hit if clear or len(hit) >= 2 else {}


def _leak_reason(st, hit):
    names = ", ".join(sorted({k or "value" for k in hit.values()})[:6])
    return "Refused with %d, but the response contains %d values from the owner's response (%s)." % (st, len(hit), names)


def own_page(f, account):
    """True if the request is the account's own check address: a page that answers everybody with their own profile."""
    u = urllib.parse.urlsplit((account.get("control") or "").strip())
    return bool(u.hostname) and u.hostname.lower() == f["host"].lower() and (u.path or "/") == f["path"].split("?")[0]


def judge(base, test, marker="", sent="", ignore=""):
    """Compares the owner's answer (base) with the other account's (test). Returns (verdict, reason).
    A 'possible' is a lead to check by hand, never a confirmed finding.
    sent: what the other account sent, so that an echo of it is not taken for a leak. ignore: text that also comes
    back for an id nobody has."""
    if test["status"] is None:
        return ERR, "No response: " + (test.get("error") or "unknown error")
    text = test["resp_body"]["text"]
    if marker and marker in text:
        return HIT, "The response contains the marker %s." % marker
    if base["status"] is None or not 200 <= base["status"] < 300:
        return VOID, "The owner got %s too, so the comparison proves nothing." % (base["status"] or "no response")
    st = test["status"]
    if not 200 <= st < 300:
        hit = {v: k for v, k in leaked(base, test, sent).items() if not ignore or v not in ignore}
        if hit:
            return HIT, _leak_reason(st, hit)
        if base["resp_body"]["binary"] and test["resp_body"]["binary"] and (base["resp_len"] or 0) > 200 and base["resp_len"] == test["resp_len"]:
            return HIT, "Refused with %d, but the response is exactly as large as the owner's file." % st
    if st in (401, 403):
        return HELD, "Refused with %d." % st
    if st == 404:
        return UNSURE, "404. Proves nothing until the owner has got 200 now and a made-up id has been tried."
    if 300 <= st < 400:
        return LOOK, "Redirected (%d). Often to the login page, but check." % st
    if 200 <= st < 300:
        if base["resp_body"]["binary"] or test["resp_body"]["binary"]:
            same = base["resp_len"] == test["resp_len"]
            return (HIT, "Same status and size as the owner (binary content).") if same else (LOOK, "2xx but a different size.")
        if nothing_in(base["resp_body"]["text"]) and nothing_in(text):
            return UNSURE, "Both got an empty response. The owner has nothing there, so the test proves nothing. Create an object on the owner account and run again."
        sim = _similar(base["resp_body"]["text"], text)
        if sim >= 0.9 and (text.strip() or base["resp_len"] == test["resp_len"]):
            if not text.strip():
                return LOOK, "Same empty 2xx response as the owner. Says little without seeing the effect."
            return HIT, "Got practically the same response as the owner (%d %% alike)." % round(sim * 100)
        return LOOK, "Got %d but different content (%d %% alike)." % (st, round(sim * 100))
    return LOOK, "Unexpected status %d." % st


ID = re.compile(r"^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|(?=.*\d)[A-Za-z0-9_-]{16,})$", re.I)
SHORT_ID = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])(?!v\d+$|[a-z]+\d$)[A-Za-z0-9_-]{5,15}$")          # Ab3xK9, not v2 or oauth2


def _is_id(s):
    return bool(ID.match(s) or SHORT_ID.match(s))


def made_up_path(path):
    """The same address with its last id swapped for one nobody has, in the same shape. '' if it holds no id."""
    p, q, query = path.partition("?")
    segs = p.split("/")
    for i in range(len(segs) - 1, -1, -1):
        if _is_id(segs[i]):
            segs[i] = _made_up(segs[i])
            return "/".join(segs) + q + query
    pairs = query.split("&") if query else []
    for i in range(len(pairs) - 1, -1, -1):
        k, eq, v = pairs[i].partition("=")
        if eq and _is_id(v):
            pairs[i] = k + "=" + _made_up(v)
            return p + "?" + "&".join(pairs)
    return ""


def _made_up(v):
    if v.isdigit():
        return "9" * max(len(v), 3) if v != "9" * len(v) else "8" * len(v)
    out, n = [], 0
    for c in v:                                # keeps length, case, dashes and which characters are digits
        n += 1
        if c.isdigit():
            out.append(str((int(c) + n) % 10))
        elif c in "abcdefABCDEF" and re.fullmatch(r"[0-9a-fA-F-]+", v):
            s = "abcdef"[("abcdef".index(c.lower()) + n) % 6]
            out.append(s.upper() if c.isupper() else s)
        elif c.isalpha():
            s = chr((ord(c.lower()) - 97 + n) % 26 + 97)
            out.append(s.upper() if c.isupper() else s)
        else:
            out.append(c)
    if len(v) == 36 and v[8] == "-":           # a UUID keeps its version and variant, or it is refused for its form
        out[14], out[19] = v[14], v[19]
    return "".join(out)


def _refusal(f, base, test, owner, who, send_as):
    """A 403 or 404 for the test account counts as held only when the owner gets through now, and for reading
    also when an invented id is answered the same way. Returns (verdict, reason, brief of the invented-id answer)."""
    st = test["status"]
    if not owner:
        return UNSURE, "Refused with %d, but the owner's request was not sent again. Choose the owner account under Compare with for a reliable answer." % st, None
    if base["status"] is None or not 200 <= base["status"] < 300:
        return UNSURE, "The owner got %s too just now, so %d for the test account proves nothing." % (base["status"] or "no response", st), None
    if changes(f):
        return UNSURE, "Refused with %d, but the status does not prove that nothing was written. Enter a check request (a GET where the owner reads the object) and run again." % st, None
    fake = made_up_path(f["path"]) if f["method"] == "GET" else ""
    if not fake and st == 404 and f["method"] == "GET":
        return UNSURE, "404 for the test account, but the address has no id that can be swapped for a made-up one, so it is impossible to say whether the access check or the address gave the response.", None
    if not fake:
        return HELD, "Refused with %d, and the owner can reach it now.%s" % (st, "" if f["method"] == "GET" else " A made-up id is only tried for GET."), None
    ghost = send_as(who, dict(f, path=fake))
    if ghost["status"] is None:
        return HELD, "Refused with %d, and the owner can reach it now. The check with a made-up id got no response." % st, _brief(ghost)
    own, inv = next(((a, b) for a, b in zip(re.split(r"[/?&=]", f["path"]), re.split(r"[/?&=]", fake)) if a != b), ("", ""))
    norm = lambda x, i: even(x["resp_body"]["text"].replace(i, "{id}") if i else x["resp_body"]["text"])
    if ghost["status"] == st and _similar(norm(test, own), norm(ghost, inv)) >= 0.9:
        return HELD, "Refused with %d, the same response as for a made-up id, and the owner can reach it now." % st, _brief(ghost)
    if 200 <= ghost["status"] < 300:
        return UNSURE, "Refused with %d, but a made-up id gave %d. So the status proves nothing here." % (st, ghost["status"]), _brief(ghost)
    if ghost["status"] >= 500:
        return UNSURE, "Refused with %d, but a made-up id gave a server error (%d)." % (st, ghost["status"]), _brief(ghost)
    return HELD, ("Refused with %d, and the owner can reach it now. A made-up id gets a different response (%d), so the response reveals "
                  "that the object exists." % (st, ghost["status"])), _brief(ghost)


def changes(f):
    """Why a stored request may change something, or ''."""
    return effect.reason(f["method"], f["path"], (f.get("req_body") or {}).get("text") or "", f.get("req_headers") or ())


def _state(x):
    return x["status"], x["resp_body"]["text"], x["resp_len"]


def _write_test(read, send_test, send_owner):
    """Did the other account's request change the object? The owner reads it before and after. Then the owner sends the
    same request: only if that shows in the reading does "nothing changed" mean that the lock held.
    Returns (verdict, reason, owner's answer, test's answer, ids of the readings)."""
    before, again = read(), read()
    ids = [before["id"], again["id"]]
    if before["status"] is None or not 200 <= before["status"] < 300:
        return UNSURE, "The check request gave the owner %s, so nothing that changes data was sent." % (before["status"] or "no response"), before, None, ids
    if _state(before) == _state(again):
        look = _state
    else:
        look = lambda x: (x["status"], even(x["resp_body"]["text"]))
        if look(before) != look(again):
            return UNSURE, "The check request gives a different response each time, so a change cannot be seen. Nothing that changes data was sent. Choose another GET.", before, None, ids
    test = send_test()
    after = read()
    ids.append(after["id"])
    st = test["status"]
    if look(after) != look(before):
        return HIT, "The object was changed by the test account's request, which returned %s." % (st or "nothing"), before, test, ids
    base = send_owner()
    own = read()
    ids.append(own["id"])
    if base["status"] is None or not 200 <= base["status"] < 300:
        return UNSURE, "Nothing changed, but the owner got %s for the same request, so the test proves nothing." % (base["status"] or "no response"), base, test, ids
    if look(own) == look(after):
        return UNSURE, "Nothing changed, but the owner's own request does not show in the check either. Change the value in the request, or choose a GET that shows it.", base, test, ids
    if st is None:
        return ERR, "No response: " + (test.get("error") or "unknown error"), base, test, ids
    if 200 <= st < 300:
        return LOOK, "The test account got %d, but the object did not change. The owner's request did change it." % st, base, test, ids
    return HELD, "Refused with %d. The object was unchanged afterwards, and the same request from the owner did change it." % st, base, test, ids


WALL_TEXT = re.compile(r"<title>(?:Just a moment|Attention Required)|/cdn-cgi/challenge-platform/|cf-chl-|cf-error-details|captcha-delivery\.com|_Incapsula_Resource|px-captcha|awswaf\.com", re.I)
BROWSER = [("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"),
           ("Accept", "*/*"), ("Accept-Language", "en-US,en;q=0.9")]
ONLY_HERE = {"if-none-match", "if-modified-since", "range", "if-range"}      # would give 304 or a part instead of the page
SAME_BROWSER = re.compile(r"^(user-agent|accept|accept-language|sec-ch-ua.*|sec-fetch-(dest|mode|site))$", re.I)


def bot_wall(f):
    """True if a bot check (Cloudflare and the like) answered instead of the site. That says nothing about the login."""
    if f.get("status") not in (403, 405, 429, 503):
        return False
    h = {k.lower(): v.lower() for k, v in f.get("resp_headers") or []}
    return "cf-mitigated" in h or "x-datadome" in h or "x-amzn-waf-action" in h or bool(WALL_TEXT.search((f["resp_body"].get("text") or "")[:200_000]))


def _like_browser(history, scheme, host, path, strip):
    """(headers, HTTP version) as your test browser sent them to this host: the same address if there is one, else the
    headers that only describe the browser. Never a login."""
    near = None
    for r in history.db.execute("SELECT id, method, path FROM flows WHERE host=? AND scheme=? AND substr(tool,1,5)='proxy' AND status IS NOT NULL ORDER BY id DESC LIMIT 400", (host, scheme)):
        if r["method"] == "GET" and r["path"] == path:
            near = r
            break
        near = near or r
    f = history.get(near["id"]) if near else None
    if not f:
        return list(BROWSER), "HTTP/1.1"
    same = near["method"] == "GET" and near["path"] == path
    keep = [(k, v) for k, v in f["req_headers"] if not k.startswith(":") and k.lower() not in strip | ONLY_HERE | {"host", "content-length", "content-type", "content-encoding", "connection"}
            and not SESSION_NAME.search(k) and (same or SAME_BROWSER.match(k))]
    have = {k.lower() for k, _ in keep}
    return keep + [x for x in BROWSER if x[0].lower() not in have], "HTTP/2" if str(f["http_version"] or "").startswith("HTTP/2") and scheme == "https" else "HTTP/1.1"


def login_state(account, gate, history, marker_cfg):
    """Asks for the account's check address. (True, '') = logged in, (False, why) = not, (None, why) = cannot be told."""
    url = (account or {}).get("control", "")
    if not url:
        return True, ""
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return False, "The check address for %s is not a complete address." % account["name"]
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    own = {k.lower() for k, _ in account["headers"]}
    headers, version = _like_browser(history, u.scheme, u.hostname.lower(), path, own | {"cookie", "authorization"})
    raw = "GET %s %s\n%s\n\n" % (path, version, "\n".join("%s: %s" % (k, v) for k, v in headers + [tuple(x) for x in account["headers"]]))
    fid = sender.send("%s://%s" % (u.scheme, u.netloc), raw, gate, history, marker_cfg, tool="abtest", who=account["name"])
    f = history.get(fid)
    st, name = f["status"], account["name"]
    if st is not None and 200 <= st < 300:
        return True, ""
    if bot_wall(f):
        return None, ("A bot check answered the login check of %s with %s (request %d), so it cannot be told whether the login works. "
                      "It may be fine. Try the check address in the test browser." % (name, st, fid))
    if st in (401, 403) or st is not None and 300 <= st < 400:
        return False, "The check of %s returned %s (request %d). The login seems to have expired." % (name, st, fid)
    return None, "The check of %s returned %s (request %d), so it cannot be told whether the login works." % (name, st or "no response", fid)


def _control(account, gate, history, marker_cfg):
    """Returns '' or a reason to stop. A bot check is no reason to stop: it is noted, and each answer is judged with it in mind."""
    alive, why = login_state(account, gate, history, marker_cfg)
    if alive is None and why.startswith("A bot check"):
        JOB["note"] = why
        return ""
    return why and why + " The test stopped."


def _ensure(acc, account, gate, history, marker_cfg):
    """Checks the session; if it has expired and the account has a renewal request, renews it and checks again.
    Returns (account with current headers, '' or a reason to stop)."""
    if not account:
        return account, ""
    why = _control(account, gate, history, marker_cfg)
    if not why:
        return account, ""
    if not account.get("refresh_raw"):
        return account, why
    ok, msg = session.refresh(acc, account, gate, history, marker_cfg)
    JOB["note"] = msg
    if not ok:
        return account, why + " " + msg
    account = acc.get(account["id"])
    why = _control(account, gate, history, marker_cfg)
    return account, (why + " (even after renewal)") if why else ""


def run(db_path, gate, spec, marker_cfg=""):
    """spec: {numbers, as_id, base_id, anon, changing, marker, check}. check: a GET where the owner reads what the
    changing requests change. Fills JOB as it goes."""
    h = History(db_path)
    try:
        acc = Accounts(h)
        who, owner = acc.get(spec["as_id"]), acc.get(spec.get("base_id") or 0)
        strip = acc.session_names() | {"cookie", "authorization"}
        program = program_key(gate.d.get("active"))
        why = next((w for w in (acc.fits(a, program, h_) for a in (who, owner) if a for h_ in [None]) if w), "")
        if not why:
            who, why = _ensure(acc, who, gate, h, marker_cfg)
        if not why:
            owner, why = _ensure(acc, owner, gate, h, marker_cfg)
        if why:
            JOB["error"] = why
            return
        check = h.get(spec["check"]) if spec.get("check") else None
        if spec.get("check") and (not check or changes(check) or (check["program"] and check["program"] != program)):
            JOB["error"] = "The check request must be a GET in the history that reads the object, in the same program."
            return
        if check and not owner:
            JOB["error"] = "A check request needs you to choose the owner account."
            return
        for i, n in enumerate(spec["numbers"]):
            if JOB["stop"]:
                JOB["note"] = "Stopped."
                break
            if i and i % 20 == 0 and (who.get("control") or (owner or {}).get("control")):   # sessions can expire mid-run
                who, why = _ensure(acc, who, gate, h, marker_cfg)
                if not why:
                    owner, why = _ensure(acc, owner, gate, h, marker_cfg)
                if why:
                    JOB["error"] = why
                    return
            f = h.get(n)
            row = {"nr": n, "method": f["method"] if f else "", "host": f["host"] if f else "", "path": f["path"] if f else "",
                   "base": None, "test": None, "anon": None, "verdict": SKIP, "why": ""}
            JOB["rows"].append(row)
            if not f:
                row["why"] = "The request is not in the history."
            elif f["status"] == 101 or f["ws_count"]:
                row["why"] = "WebSocket requests are not tested here."
            elif f["program"] and f["program"] != program:
                row["why"] = "The request belongs to another program (%s)." % f["program"]
            elif changes(f) and not spec.get("changing"):
                row["why"] = changes(f) + " Requests that change data are not turned on."
            elif any(acc.fits(a, program, f["host"]) for a in (who, owner) if a):
                row["why"] = next(filter(None, (acc.fits(a, program, f["host"]) for a in (who, owner) if a)))
            else:
                default = (f["scheme"] == "https" and f["port"] == 443) or (f["scheme"] == "http" and f["port"] == 80)
                target = "%s://%s%s" % (f["scheme"], f["host"], "" if default else ":%d" % f["port"])
                original = h.req_bytes(n)

                def send_as(account, flow=f):
                    return h.get(sender.send(target, as_account(flow, account, strip, original), gate, h, marker_cfg, tool="abtest",
                                             original=original, who=account["name"] if account else NONE))
                sent = f["path"] + " " + (f["req_body"]["text"] or "")
                if check and changes(f):
                    cdef = (check["scheme"] == "https" and check["port"] == 443) or (check["scheme"] == "http" and check["port"] == 80)
                    ctarget = "%s://%s%s" % (check["scheme"], check["host"], "" if cdef else ":%d" % check["port"])

                    def read():
                        o = h.req_bytes(check["id"])
                        return h.get(sender.send(ctarget, as_account(check, owner, strip, o), gate, h, marker_cfg, tool="abtest", original=o, who=owner["name"]))
                try:
                    if check and changes(f):
                        bad = acc.fits(owner, program, check["host"])
                        if bad:
                            row["why"] = bad
                        else:
                            row["verdict"], row["why"], base, test, row["checks"] = _write_test(read, lambda: send_as(who), lambda: send_as(owner))
                            row["base"], row["test"] = _brief(base), _brief(test) if test else None
                            if test and test["status"] and row["verdict"] != HIT:
                                v, why = judge(base, test, spec.get("marker", ""), sent)
                                if v == HIT and not 200 <= test["status"] < 300:
                                    row["verdict"], row["why"] = v, why
                        JOB["done"] += 1
                        continue
                    base = send_as(owner) if owner else f
                    test = send_as(who)
                    if (test["status"] == 401 or (test["status"] or 0) // 100 == 3) and who.get("control") and who.get("refresh_raw") \
                            and _control(who, gate, h, marker_cfg):
                        # the control fails too, so the session ran out - not the access check: renew and send again
                        who, why = _ensure(acc, who, gate, h, marker_cfg)
                        if why:
                            JOB["error"] = why
                            return
                        test = send_as(who)
                    row["base"], row["test"] = _brief(base), _brief(test)
                    row["verdict"], row["why"] = judge(base, test, spec.get("marker", ""), sent)
                    if bot_wall(test) or owner and bot_wall(base):
                        row["verdict"], row["why"] = UNSURE, "A bot check answered instead of the site, so this says nothing about the access check. Send it from the test browser instead."
                        JOB["done"] += 1
                        continue
                    if row["verdict"] == HIT and "practically the same" in row["why"] and own_page(f, who) \
                            and base["resp_body"]["text"] != test["resp_body"]["text"]:
                        row["verdict"], row["why"] = LOOK, ("The check address shows each account its own profile, so similar answers are normal. "
                                                            "Click the row: it is only a leak if the test account sees the owner's details.")
                    fake = made_up_path(f["path"]) if f["method"] == "GET" and not changes(f) else ""
                    if row["verdict"] == HIT and not 200 <= (test["status"] or 0) < 300 and "the marker" not in row["why"] and fake:
                        ghost = send_as(who, dict(f, path=fake))         # what also comes back for an id nobody has is no leak
                        row["made_up"] = _brief(ghost)
                        row["verdict"], row["why"] = judge(base, test, spec.get("marker", ""), sent, ghost["resp_body"]["text"] or "")
                    if test["status"] == 401 and row["verdict"] == HELD and not who.get("control"):
                        row["verdict"], row["why"] = UNSURE, "401 can also mean that the test account's login has expired. Add a check address to the account and run again."
                    if row["verdict"] in (HELD, UNSURE) and (test["status"] in (403, 404) or test["status"] == 401 and changes(f)):
                        row["verdict"], row["why"], row["made_up"] = _refusal(f, base, test, owner, who, send_as)
                    if spec.get("anon"):
                        anon = send_as(None)
                        row["anon"] = _brief(anon)
                        v, why = judge(base, anon, spec.get("marker", ""), sent)
                        if v == HIT and ("the marker" in why or not 200 <= anon["status"] < 300):
                            row["verdict"], row["why"] = HIT, "Without a login: " + why
                        elif v == HIT and row["verdict"] == HIT:
                            row["verdict"] = OPEN   # same answer with no login at all
                            row["why"] = "Same response even without a login: public content, or no access check at all."
                except sender.Blocked as e:
                    if not gate.permit_tool(f["host"])[0] and gate.in_scope(f["host"]):
                        JOB["error"] = str(e)      # paused or rules not confirmed: nothing more will go through
                        return
                    row["why"] = str(e)
                except ValueError as e:
                    row["verdict"], row["why"] = ERR, str(e)
            JOB["done"] += 1
    except Exception as e:
        JOB["error"] = "%s: %s" % (type(e).__name__, e)
    finally:
        h.close()
        JOB["running"] = False


def _brief(f):
    return {"id": f["id"], "status": f["status"], "len": f["resp_len"], "error": f["error"]}


def start(db_path, gate, spec, marker_cfg=""):
    if JOB["running"]:
        raise RuntimeError("A test is already running.")
    if not spec["numbers"]:
        raise ValueError("Enter which requests to test.")
    if len(spec["numbers"]) > MAX_FLOWS:
        raise ValueError("At most %d requests per run." % MAX_FLOWS)
    JOB.update(running=True, total=len(spec["numbers"]), done=0, rows=[], error="", note="", stop=False)
    threading.Thread(target=run, args=(db_path, gate, spec, marker_cfg), daemon=True).start()

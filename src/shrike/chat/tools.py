"""shrike's tools for the assistant. The MCP server only relays; all logic and every safety check is here.

Secrets are hidden before the model sees anything: login headers as [hidden], and tokens, codes and keys in
addresses, requests and responses as [hidden:xxxxxxxxxx], where the same secret always has the same label. To use
them again, repeater_send takes base_flow: hidden values are put back from that recorded request."""
import json
import re
import time

from .. import jobs
from ..ab import runner as ab
from ..ab import who as labels
from ..ab.accounts import SESSION_NAME, Accounts
from ..proxy.history import History
from ..repeater import effect, parallel, sender
from ..workspace import masking
from ..workspace.store import Workspace, program_key
from .toollist import TOOLS  # noqa: F401  (the app reads it from here)

MASK = "[hidden]"
HIDDEN = re.compile(r"\[hidden:[0-9a-f]{10}\]")
def shown(word):
    return word or "unknown"


def _today(raw):
    """Labels copied from older notes."""
    return re.sub(r"\[dold(?=[\]:])", "[hidden", raw)
READ_METHODS = ("GET", "HEAD", "OPTIONS")


def mask(headers, m=None):
    m = m or masking.Masker(label=masking.hashed)
    return [(k, MASK if masking.login_header(k) else m.clean(v)) for k, v in headers]


def masker(*flows):
    m = masking.Masker(label=masking.hashed)
    for f in flows:
        m.flow(f)
    return m


def fmt_flow(f, limit=6000, m=None):
    limit = max(500, min(int(limit or 6000), 40000))
    m = m or masker(f)
    out = ["#%d  %s  tool=%s  who=%s" % (f["id"], f["scheme"] + "://" + f["host"] + ("" if f["port"] in (80, 443) else ":%d" % f["port"]), shown(f["tool"]), shown(f.get("who"))),
           "", "%s %s %s" % (f["method"], m.clean(f["path"]), f.get("http_version") or "HTTP/1.1")]
    out += ["%s: %s" % h for h in mask(f["req_headers"], m) if not h[0].startswith(":")]
    b = f["req_body"]
    out += ["", "[binary, %d bytes]" % b["len"] if b["binary"] else m.clean(b["text"])[:limit]]
    if f.get("error"):
        out += ["", "ERROR: " + f["error"]]
    if f["status"] is not None:
        out += ["", "--- response ---", "%s" % f["status"]]
        out += ["%s: %s" % h for h in mask(f["resp_headers"], m)]
        rb = f["resp_body"]
        text = "[binary, %d bytes]" % rb["len"] if rb["binary"] else m.clean(rb["text"])[:limit]
        out += ["", text + ("\n[... %d bytes in all]" % rb["len"] if not rb["binary"] and rb["len"] > limit else "")]
    return "\n".join(out)


def _unmask(raw, base):
    raw = _today(raw)
    if MASK not in raw and not HIDDEN.search(raw):
        return raw
    if not base:
        raise ValueError("The request contains [hidden] but no base_flow, so the real values cannot be put in.")
    if HIDDEN.search(raw):
        m = masker(base)
        for part in [base["path"], base["req_body"]["text"], base["resp_body"]["text"]] + [v for k, v in base["req_headers"] + base["resp_headers"] if not masking.login_header(k)]:
            m.clean(part)                          # makes the same labels as when it was shown
        real_of = {masking.hashed(v): v for v in list(m.found) + list(m._labels)}

        def back(x):
            if x.group(0) not in real_of:
                raise ValueError("%s is not in base_flow #%d." % (x.group(0), base["id"]))
            return real_of[x.group(0)]
        raw = HIDDEN.sub(back, raw)
    if MASK not in raw:
        return raw
    real = {}
    for k, v in base["req_headers"]:
        real.setdefault(k.lower(), v)
    head, sep, body = re.sub(r"\r\n", "\n", raw.split("\n\n", 1)[0]) if "\r\n\r\n" not in raw else raw.split("\r\n\r\n", 1)[0].replace("\r\n", "\n"), "", ""
    if "\r\n\r\n" in raw:
        sep, body = "\n\n", raw.split("\r\n\r\n", 1)[1]
    elif "\n\n" in raw:
        sep, body = "\n\n", raw.split("\n\n", 1)[1]
    lines = []
    for ln in head.split("\n"):
        if ":" in ln:
            k, v = ln.split(":", 1)
            if v.strip() == MASK:
                if k.strip().lower() not in real:
                    raise ValueError("base_flow #%d has no header %s." % (base["id"], k.strip()))
                ln = "%s: %s" % (k.strip(), real[k.strip().lower()])
        lines.append(ln)
    head = "\n".join(lines)
    if MASK in head:
        raise ValueError("[hidden] may only be the whole value of a header.")
    return head + sep + body


def _j(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str)


def _brief(f):
    return {"flow": f["id"], "status": f["status"], "len": f["resp_len"], "ms": round(f["duration"] * 1000) if f["duration"] is not None else None,
            "who": shown(f["who"]), "program": f["program"], **({"error": f["error"]} if f["error"] else {})}


def _account(h, gate, name):
    """The saved account by name, checked against the active program. None = logged out."""
    if str(name or "").strip().lower() in ("none", "no login", "logged out", "utloggad", "anon"):
        return None
    acc, program = Accounts(h), program_key(gate.d.get("active"))
    fits = [a for a in acc.all() if a["name"].lower() == str(name or "").strip().lower()]
    mine = [a for a in fits if not acc.fits(a, program)]
    if not fits:
        raise ValueError("There is no account called %s. See account_list." % name)
    if not mine:
        raise ValueError(acc.fits(fits[0], program))
    return mine[0]


def _changing(method, args, body="", path="", headers=()):
    """Reading always goes. Anything that may change something only when the caller says that it is meant."""
    why = effect.reason(method, path, body, headers)
    if why and args.get("changing") is not True:
        raise ValueError(why + " Pass changing=true if that is what you mean.")


SEARCH_SECONDS = 20          # a search answers within this time, and says how far back it got
NEAR = 20000


def _window(text, q):
    """The surroundings of a hit in a large text. Wide enough that no secret is cut in half where the hit is shown."""
    if len(text) <= 300000:
        return text
    at = text.lower().find(q.lower())
    return text[max(0, at - NEAR):at + NEAR] if at >= 0 else ""


def _flow(h, n, gate=None):
    f = h.get(int(n or 0))
    if not f:
        raise ValueError("That id is not in the history.")
    if gate is not None and f["program"] and f["program"] != program_key(gate.d.get("active")):
        raise ValueError("Request #%d belongs to another program (%s) than the one chosen." % (f["id"], f["program"]))
    return f


def _target(f):
    default = (f["scheme"] == "https" and f["port"] == 443) or (f["scheme"] == "http" and f["port"] == 80)
    return "%s://%s%s" % (f["scheme"], f["host"], "" if default else ":%d" % f["port"])


def _raw_as(h, f, account):
    strip = Accounts(h).session_names() | {"cookie", "authorization"} | {k.lower() for k, _ in f["req_headers"] if SESSION_NAME.search(k)}
    return ab.as_account(f, account, strip, h.req_bytes(f["id"]))


_SKIP_HEADERS = re.compile(r"^(date|age|expires|last-modified|etag|x-request-id|x-trace.*|cf-ray|x-amz.*|report-to|nel|server-timing|x-runtime|content-length|set-cookie|alt-svc)$", re.I)


def _even(f, m):
    text = "[binary, %d bytes]" % f["resp_body"]["len"] if f["resp_body"]["binary"] else f["resp_body"]["text"]
    if text.lstrip()[:1] in "{[" and text.strip():
        try:
            text = json.dumps(json.loads(text), indent=1, ensure_ascii=False, sort_keys=True)
        except ValueError:
            pass
    text = ab.even(text)
    head = sorted("%s: %s" % (k.lower(), v) for k, v in mask(f["resp_headers"], m) if not _SKIP_HEADERS.match(k))
    return ["status %s" % f["status"]] + head + [""] + m.clean(text).split("\n")


def _more(name, args, ctx, h):
    """These tools all answer with compact JSON."""
    gate, marker = ctx["gate"], ctx.get("marker", "")
    program = program_key(gate.d.get("active"))
    if name == "scope_check":
        r = gate.explain(str(args.get("url") or ""))
        return _j(dict(r, program=(gate.d.get("active") or {}).get("name", ""), may_send=gate.permit_tool(r["host"])[0] if r["host"] else False,
                       blocked_because=gate.permit_tool(r["host"])[1] if r["host"] else ""))
    if name == "account_list":
        acc = Accounts(h)
        return _j([{"name": a["name"], "hosts": (a.get("hosts") or "").split(), "check": bool(a["control"]), "renews": bool(a.get("refresh_raw")),
                    "usable": not acc.fits(a, program), **({"why": acc.fits(a, program)} if acc.fits(a, program) else {})} for a in acc.all()])
    if name == "session_check":
        a = _account(h, gate, args.get("account"))
        if not a or not a["control"]:
            raise ValueError("The account has no check address. The user can add one under Access tests.")
        alive, why = ab.login_state(a, gate, h, marker)
        return _j({"account": a["name"], "alive": alive if alive is not None else "unknown", **({"why": why} if why else {})})
    if name == "send_as":
        f = _flow(h, args.get("flow_id"), gate)
        a = _account(h, gate, args.get("account"))
        why = Accounts(h).fits(a, program, f["host"]) if a else ""
        if why:
            raise ValueError(why)
        method = str(args.get("method") or f["method"]).upper()
        if not re.fullmatch(r"[A-Z]{1,20}", method):
            raise ValueError("The method does not look right.")
        head, _, body = _raw_as(h, f, a).partition("\n\n")
        path = _unmask(str(args.get("path") or f["path"]), f) if args.get("path") else f["path"]
        if not path.startswith("/") or re.search(r"\s", path):
            raise ValueError("The path must start with / and have no spaces.")
        first, _, rest = head.partition("\n")
        if args.get("body") is not None:
            body = _unmask(str(args["body"]), f)
        _changing(method, args, body, path, f["req_headers"])
        raw = "%s %s %s\n%s\n\n%s" % (method, path, first.rsplit(" ", 1)[1], rest, body)
        fid = sender.send(_target(f), raw, gate, h, marker, tool="assistant", original=h.req_bytes(f["id"]), who=a["name"] if a else labels.NONE)
        got = h.get(fid)
        m = masker(got, f)
        limit = max(200, min(int(args.get("body_limit") or 3000), 40000))
        return _j(dict(_brief(got), body="[binary]" if got["resp_body"]["binary"] else m.clean(got["resp_body"]["text"])[:limit]))
    if name == "ab_test":
        who, owner = _account(h, gate, args.get("test_as")), _account(h, gate, args.get("owner"))
        if not who or not owner:
            raise ValueError("Both test_as and owner must be saved accounts. Use anon=true to also try without a login.")
        numbers = ab.parse_numbers(str(args.get("flows") or ""))
        ok, why = gate.permit_tool("")
        if not ok and "out of scope" not in why:
            raise ValueError(why)
        ab.start(ctx["history_db"], gate, {"numbers": numbers, "as_id": who["id"], "base_id": owner["id"], "anon": bool(args.get("anon")),
                                           "changing": args.get("changing") is True, "marker": str(args.get("marker") or "").strip(),
                                           "check": _flow(h, args["check_flow"], gate)["id"] if args.get("check_flow") else 0}, marker)
        return _j({"job_id": "ab", "requests": len(numbers)})
    if name == "parallel_send":
        f = _flow(h, args.get("flow_id"), gate)
        _changing(f["method"], args, f["req_body"]["text"], f["path"], f["req_headers"])
        a = _account(h, gate, args["account"]) if args.get("account") else None
        why = Accounts(h).fits(a, program, f["host"]) if a else ""
        if why:
            raise ValueError(why)
        original = h.req_bytes(f["id"])
        raw = _raw_as(h, f, a) if args.get("account") else sender.raw_from_flow(f, original)
        ids, group = parallel.burst(_target(f), raw, gate, h, marker, int(args.get("count") or 2), original=original,
                                    who=(a["name"] if a else labels.NONE) if args.get("account") else (f["who"] or None))
        return _j({"group": group, "answers": [_brief(h.get(i)) for i in ids]})
    if name == "flow_diff":
        import difflib
        a, b = _flow(h, args.get("a")), _flow(h, args.get("b"))
        m = masker(a, b)
        lines = list(difflib.unified_diff(_even(a, m), _even(b, m), "#%d" % a["id"], "#%d" % b["id"], n=1, lineterm=""))
        return _j({"same": not lines, "a": _brief(a), "b": _brief(b), "diff": "\n".join(x[:400] for x in lines[:200])[:12000], "cut": len(lines) > 200})
    if name == "body_search":
        q = str(args.get("q") or "")
        if len(q) < 2:
            raise ValueError("Write at least two characters to search for.")
        out, end = [], time.time() + SEARCH_SECONDS + 5
        rows = h.list({"q": q, "deep": "1", "host": str(args.get("host") or ""), "who": labels.NONE if str(args.get("who") or "").lower() == "no login" else str(args.get("who") or ""), "limit": min(int(args.get("limit") or 15), 40),
                       "before": int(args.get("before") or 0)}, budget=SEARCH_SECONDS)
        back_to = h.searched_to
        for n, r in enumerate(rows):
            if n and time.time() > end:
                back_to = rows[n - 1]["id"]            # the rest of the hits come with the next call
                break
            f = h.get(r["id"], full=True)
            for b in (f["req_body"], f["resp_body"]):
                b["text"] = _window(b["text"], q)
            m = masker(f)
            hits = []
            for where, text in (("path", f["path"]), ("request", f["req_body"]["text"]), ("response", f["resp_body"]["text"]),
                                ("request headers", "\n".join("%s: %s" % tuple(x) for x in f["req_headers"])), ("response headers", "\n".join("%s: %s" % tuple(x) for x in f["resp_headers"]))):
                if q.lower() not in text.lower():
                    continue
                if where.endswith("headers"):
                    text = "\n".join("%s: %s" % x for x in mask(f["req_headers"] if where.startswith("req") else f["resp_headers"], m))
                c = m.clean(text)                    # the whole text first, then cut: half a token is still a leak
                at = c.lower().find(q.lower())
                hits.append({"in": where, "text": " ".join(c[max(0, at - 100):at + len(q) + 100].split()) if at >= 0 else "[the hit is a hidden secret]"})
            out.append(dict(_brief(f), method=f["method"], host=f["host"], path=m.clean(f["path"])[:200], hits=hits[:3]))
        more = {"searched_back_to": back_to, "next": "Time ran out. Go on with before=%d." % back_to} if back_to else {}
        return _j(dict({"rows": out, "complete": not back_to and len(rows) < min(int(args.get("limit") or 15), 40)}, **more))
    if name == "flow_label":
        f = _flow(h, args.get("flow_id"))
        h.set_label(f["id"], args.get("who"), args.get("note"))
        return _j(_brief(h.get(f["id"])))
    if name in ("routes_uncalled", "old_vs_new"):
        d = ctx["surface"]()
        if d.get("building"):
            return _j({"building": True, "step": d["building"]["step"], "note": "The list is being built. Ask again in a while."})
        if name == "old_vs_new":
            slim = lambda r: {"call": r["label"], "host": r["host"], "method": r["method"], "proof": r["proof"], "status": r["statuses"], "flow": r["last"]}
            return _j([{"topic": c["topic"], "with_proof": [slim(r) for r in c["with"]], "without_proof": [slim(r) for r in c["without"]]} for c in d["compare"]])
        q, kind = str(args.get("q") or "").lower(), str(args.get("kind") or "")
        rows = [i for i in d["items"] if not i["called"] and (not kind or i["kind"] == kind) and (not args.get("fresh") or i["fresh"]) and (not q or q in (i["name"] + i["value"]).lower())]
        return _j({"total": len(rows), "rows": [{"kind": i["kind"], "name": i["name"] or i["value"], "host": i["host"], "script_flow": i["source"],
                                                 "first_seen": time.strftime("%Y-%m-%d", time.gmtime(i["first_seen"])), "fresh": i["fresh"]} for i in rows[:max(1, min(int(args.get("limit") or 80), 400))]]})
    if name == "passive_notes":
        from ..insight.passive import Passive
        rows = [r for r in Passive(h).list(str(args.get("host") or "")) if not args.get("level") or r["level"] == {"medel": "medium", "låg": "low"}.get(args["level"], args["level"])]
        return _j({"total": len(rows), "rows": [{k: r[k] for k in ("level", "rule", "host", "place", "detail", "flow_id")} for r in rows[:max(1, min(int(args.get("limit") or 60), 300))]]})
    if name == "coverage":
        from ..insight import coverage
        d = coverage.view(program, (gate.d.get("active") or {}).get("name", ""))
        if not d["file"]:
            raise ValueError("No target file belongs to the program. The user can choose or create one under Checks, Coverage.")
        want = lambda rows: rows if args.get("all") else [r for r in rows if r["status"].lower().startswith(("not yet", "surface"))]
        cut = lambda rows: [dict(r, note=r["note"][:200]) for r in want(rows)]
        return _j({"file": d["file"], "left": d["left"], "matrix": cut(d["matrix"]), "features": cut(d["features"]), "do_not_retest": [x[:200] for x in d["closed"]][:80]})
    if name == "callback_new":
        from ..poc import callback
        if not callback.STATE["url"]:
            raise ValueError("The tunnel is not running. The user starts it under Callback.")
        tok = callback.new_token(ctx["history_db"], str(args.get("label") or ""))
        return _j({"token": tok, "url": "%s/c/%s" % (callback.STATE["url"], tok)})
    if name == "callback_hits":
        from ..poc import callback
        tok, since = str(args.get("token") or ""), float(args.get("since") or 0)
        out = []
        for r in callback.view(ctx["history_db"])["log"]:
            if (not tok or r["token"] == tok) and r["ts"] >= since:
                m = masking.Masker(label=masking.hashed)
                m.headers(r["headers"])
                m.text(r["path"])
                m.text(r["body"])
                out.append({"ts": r["ts"], "token": r["token"], "label": r["label"], "ip": r["ip"], "method": r["method"], "path": m.clean(r["path"]),
                            "headers": ["%s: %s" % x for x in mask(r["headers"], m)][:30], "body": m.clean(r["body"])[:1500]})
        return _j({"tunnel": callback.STATE["url"], "hits": out[:50]})
    if name in ("report_check", "evidence_export"):
        numbers = ab.parse_numbers(str(args.get("flows") or ""))[:100]
        if name == "report_check":
            from ..workspace import check
            return _j(check.run(h, gate, numbers, marker))
        from ..workspace import export
        flows = [f for f in (h.get(n) for n in numbers) if f]
        if not flows:
            raise ValueError("Say which requests to include, e.g. 12, 15-18.")
        path, text = export.write_evidence(str(args.get("title") or "Evidence")[:120], (gate.d.get("active") or {}).get("name", ""), flows, True)
        return _j({"path": path, "flows": len(flows), "bytes": len(text.encode("utf-8"))})
    if name in ("job_status", "job_stop"):
        jid = str(args.get("job_id") or "")
        if jid == "ab":
            if name == "job_stop":
                ab.JOB["stop"] = True
            keep = ("nr", "method", "host", "path", "verdict", "why", "base", "test", "anon", "made_up", "checks")
            m = masking.Masker(label=masking.hashed)
            for r in ab.JOB["rows"]:
                m.text(r["path"])
            return _j(dict({k: ab.JOB[k] for k in ("running", "done", "total", "error", "note")},
                           rows=[dict({k: r[k] for k in keep if r.get(k) is not None}, path=m.clean(r["path"])) for r in ab.JOB["rows"]]))
        job = jobs.get(jid) if jid.isdigit() else None
        if not job:
            raise ValueError("Unknown job.")
        if name == "job_stop":
            job.stop = True
        return _j(job.view())
    if name == "pause":
        gate.update({"paused": True})
        return _j({"paused": True, "note": "" if gate.d["ai"]["resume"] else "Only the user can resume the traffic, in Shrike."})
    if name == "resume":
        gate.ai_may("resume")
        if gate.d["paused"]:
            gate.update({"paused": False})
            gate.ai_note("Resumed the traffic.")
        return _j({"paused": gate.paused})
    if name == "program_search":
        q = str(args.get("q") or "").strip()
        if len(q) < 2:
            raise ValueError("Write at least two characters in q.")
        rows = ctx["programs"]({"q": q, "open": "1"})["rows"][:max(1, min(int(args.get("limit") or 15), 40))]
        return _j([{"platform": r["platform"], "pid": r["pid"], "name": r["name"], "targets": r["scopes"], "pays": bool(r["bounty"]), "url": r["url"]} for r in rows])
    if name == "program_select":
        gate.ai_may("scope")
        before = program_key(gate.d.get("active"))
        if not ctx["activate"](str(args.get("platform") or ""), str(args.get("pid") or "")):
            raise ValueError("The radar does not know that program. Search with program_search.")
        a = gate.d["active"]
        gate.ai_note(("Updated the scope for %s." if program_key(a) == before else "Chose the program %s.") % a["name"])
        return _j({"program": a["name"], "url": a["url"], "scope_rows": [r["target"] for r in gate.d["rows"]][:100], "rate": gate.d["rate"], "marker": gate.d["marker"], "paused": gate.paused,
                   "next": "Read the rules on the program page and run rules_confirm." + (" The user resumes the traffic in Shrike." if gate.paused and not gate.d["ai"]["resume"] else "")})
    if name == "scope_change":
        said, wait = gate.ai_change(args)
        return _j({"changed": said or ("Nothing yet." if wait else "Nothing, it was already so."),
                   **({"waiting_for_user": wait, "note": "Tell the user: the question is under Scope and rules in Shrike."} if wait else {}), "include": gate.d["include"], "exclude": gate.d["exclude"], "allow": gate.d["allow"], "strict": gate.d["strict"],
                   "marker": gate.d["marker"], "rate": gate.d["rate"]})
    if name == "rules_confirm":
        page = ctx["brief"](gate.d.get("active")) if ctx.get("brief") else []
        done = gate.ai_rules(args.get("summary"), args.get("max_per_second"), args.get("quotes") or [], page)
        return _j({"rules_confirmed": done, **({} if done else {"note": "Shrike has no copy of the program page to compare with, so the user answers under Scope and rules. "
                                                                   "Tell them. With the whole page pasted under Program brief you can confirm by yourself next time."}), "rate": gate.d["rate"], "marker": gate.d["marker"], "paused": gate.paused})
    raise ValueError("Unknown tool: %s" % name)


def run(name, args, ctx):
    """ctx: {"history_db", "gate", "marker", "dom_view"}. Returns text; raises ValueError for the model to read."""
    args = args or {}
    gate = ctx["gate"]
    if name == "status":
        v = gate.view()
        active = v.get("active") or {}
        return json.dumps({"program": active.get("name", ""), "program_url": active.get("url", ""),
                           "scope_rows": [r.get("target") for r in v.get("rows", [])][:100],
                           "include": v.get("include", []), "exclude": v.get("exclude", []),
                           "user_agent_marker": v.get("marker") or ctx.get("marker", ""), "requests_per_second": v.get("rate"),
                           "rules_confirmed": v.get("rules_read"), "paused": v.get("paused"), "strict": v.get("strict"), "assistant_may": v.get("ai"), "yolo_mode": gate.ai_free(),
                           "waiting_for_user": [x["text"][:300] for x in v.get("ai_ask") or []]}, ensure_ascii=False, indent=1)
    h = ctx["open"]() if ctx.get("open") else History(ctx["history_db"])
    try:
        if name == "history_search":
            q = {k: str(args[k]) for k in ("q", "host", "method", "status") if args.get(k)}
            q["deep"] = "1" if args.get("deep") else ""
            q["limit"] = str(min(int(args.get("limit") or 40), 100))
            q["before"] = int(args.get("before") or 0)
            rows = h.list(q, budget=SEARCH_SECONDS)
            tail = "\nTime ran out at #%d. Go on with before=%d." % (h.searched_to, h.searched_to) if h.searched_to else ""
            m = masking.Masker(label=masking.hashed)
            for r in rows:
                m.text(r["path"])
            return "\n".join("#%d %s %s %s%s -> %s (%s B) %s" % (r["id"], shown(r["tool"]), r["method"], r["host"], m.clean(r["path"])[:200],
                                                                  r["status"], r["resp_len"], shown(r["who"])) for r in rows) + tail or "No hits."
        if name == "history_get":
            f = h.get(int(args.get("id") or 0))
            if not f:
                raise ValueError("That id is not in the history.")
            return fmt_flow(f, args.get("body_limit"))
        if name == "repeater_send":
            base = _flow(h, args["base_flow"], gate) if args.get("base_flow") else None
            target = str(args.get("target") or "")
            args = dict(args, raw=_today(str(args.get("raw") or "")))
            if base and sender.parse_target(target)[1] != base["host"].lower() and (MASK in str(args.get("raw")) or HIDDEN.search(str(args.get("raw")))):
                raise ValueError("base_flow #%d went to %s. Its login is not sent to another host." % (base["id"], base["host"]))
            raw = _unmask(str(args.get("raw") or ""), base)
            named = sender.other_host(target, raw)
            if named and args.get("foreign_host") is not True:
                raise ValueError("The Host header (%s) differs from the target. Pass foreign_host=true if that is the test itself." % named[:200])
            try:
                fid = sender.send(str(args.get("target") or ""), raw, gate, h, ctx.get("marker", ""), tool="assistant",
                                  original=h.req_bytes(base["id"]) if base else None)
            except sender.Blocked as e:
                raise ValueError("Shrike stopped the request: %s" % e)
            return fmt_flow(h.get(fid), args.get("body_limit"))
        if name == "dom_log":
            d = ctx["dom_view"](h, str(args.get("origin") or ""))
            out = ["Listeners:"]
            for l in d["listeners"][:60]:
                out.append("- %s via %s, origin check=%s source check=%s, seen %dx, %s\n  %s" % (
                    l["origin"], l["how"], bool(l["origin_check"]), bool(l["source_check"]), l["hits"], (l["at"] or "")[:160], l["src"][:1500]))
            out.append("Events (newest first):")
            for e in d["events"][:120]:
                out.append("- %s %s%s %s" % (e["kind"], e["origin"], " CANARY" if e["canary"] else "", json.dumps(e["detail"], ensure_ascii=False)[:600]))
            out.append("Pages:")
            out += ["- %s: %s %s" % (p["page"][:200], p["status"], p["note"] or "") for p in d["pages"][:40]]
            return masking.Masker(label=masking.hashed).clean("\n".join(out))
        if name in ("workspace_read", "workspace_add"):
            ws = Workspace(h)
            active = gate.d["active"] if gate.defined() else None
            prog = program_key(active)
            ws.touch(prog, active["name"] if active else "General")
            if name == "workspace_add":
                flow_id = int(args["flow_id"]) if args.get("flow_id") else None
                if flow_id and not h.get(flow_id):
                    raise ValueError("flow_id is not in the history.")
                ws.save_item(prog, str(args.get("kind") or ""), "[Assistant] " + str(args.get("text") or ""), 0, None, flow_id)
                return "Saved in the workspace."
            return masking.Masker(label=masking.hashed).clean(json.dumps(ws.page(prog), ensure_ascii=False, default=str))[:30000]
        return _more(name, args, ctx, h)
    except sender.Blocked as e:
        raise ValueError("Shrike stopped the request: %s" % e)
    except RuntimeError as e:
        raise ValueError(str(e))
    finally:
        h.close()

"""Fuzzer engine: positions, payload sources, the plan, and the run with its safety stops."""
import os
import threading
import urllib.parse

from ..proxy.history import History
from ..radar.service import ROOT
from ..repeater import sender

MARK = "§"
WORDLISTS = os.path.join(ROOT, "wordlists")
MAX_PAYLOADS = 20000
MAX_REQUESTS = 5000
NET_ERRORS_STOP = 8        # this many failed connections in a row stops the run
SLOW_DOWN_STOP = 5         # this many 429 answers in a row stops the run
JOB = {"running": False, "total": 0, "done": 0, "rows": [], "error": "", "note": "", "stop": False, "base": None}


def split(raw):
    """'a§x§b§y§c' -> (['a', 'b', 'c'], ['x', 'y']): the fixed text and each position's original value."""
    parts = raw.split(MARK)
    if len(parts) % 2 == 0:
        raise ValueError("The marks do not add up. Each position must be surrounded by two %s." % MARK)
    return parts[0::2], parts[1::2]


def _in_first_line(fixed, i):
    return "\n" not in "".join(fixed[: i + 1])


def build(fixed, defaults, values, exact=False):
    """Puts one value per position back into the text. Values in the request line are URL-encoded unless exact."""
    out = [fixed[0]]
    for i, v in enumerate(values):
        if v is not defaults[i] and not exact and _in_first_line(fixed, i):
            v = urllib.parse.quote(v, safe="")
        out += [v, fixed[i + 1]]
    return "".join(out)


def wordlists():
    if not os.path.isdir(WORDLISTS):
        return []
    out = []
    for name in sorted(os.listdir(WORDLISTS)):
        path = os.path.join(WORDLISTS, name)
        if os.path.isfile(path) and name != "README.txt":
            out.append({"name": name, "size": os.path.getsize(path)})
    return out[:300]


def payloads(source):
    """source: {kind: lines|range|file, ...}. Returns the payload list (capped) and whether it was cut."""
    kind = source.get("kind")
    if kind == "lines":
        items = [x for x in str(source.get("text") or "").replace("\r\n", "\n").split("\n") if x != ""]
    elif kind == "range":
        try:
            lo, hi, step = int(source.get("from")), int(source.get("to")), int(source.get("step") or 1)
            pad = int(source.get("pad") or 0)
        except (TypeError, ValueError):
            raise ValueError("The number series needs whole numbers for from and to.")
        if step < 1 or hi < lo:
            raise ValueError("The number series must go up, with a step of at least 1.")
        if (hi - lo) // step + 1 > MAX_PAYLOADS:
            raise ValueError("The number series gives more than %d values." % MAX_PAYLOADS)
        items = [str(n).zfill(pad) for n in range(lo, hi + 1, step)]
    elif kind == "file":
        name = os.path.basename(str(source.get("name") or ""))
        path = os.path.join(WORDLISTS, name)
        if not name or not os.path.isfile(path):
            raise ValueError("The word list is not in the wordlists folder.")
        items = []
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.rstrip("\r\n")
                if line:
                    items.append(line)
                if len(items) > MAX_PAYLOADS:
                    break
    else:
        raise ValueError("Choose where the values come from.")
    if not items:
        raise ValueError("The list of values is empty.")
    return items[:MAX_PAYLOADS], len(items) > MAX_PAYLOADS


def plan(raw, mode, source):
    """Every request the run would send, as (position number or 0 for all, payload)."""
    fixed, defaults = split(raw)
    if not defaults:
        raise ValueError("Mark at least one position: select text in the request and click Mark selection.")
    items, cut = payloads(source)
    if mode == "all":
        jobs = [(0, p) for p in items]
    else:
        jobs = [(i + 1, p) for i in range(len(defaults)) for p in items]
    return {"fixed": fixed, "defaults": defaults, "jobs": jobs, "cut": cut, "payloads": len(items)}


def _differs(base, status, length):
    if base is None or base["status"] is None:
        return False
    if status != base["status"]:
        return True
    return abs((length or 0) - (base["len"] or 0)) > max(50, (base["len"] or 0) * 0.10)


def run(db_path, gate, spec, marker_cfg=""):
    h = History(db_path)
    net_errors = slow = 0
    try:
        p = spec["plan"]
        fixed, defaults = p["fixed"], p["defaults"]
        todo = [(None, None)] + p["jobs"]              # the untouched request goes first, as the baseline
        for n, (pos, payload) in enumerate(todo):
            if JOB["stop"]:
                JOB["note"] = "Stopped after %d requests." % JOB["done"]
                break
            if payload is None:
                values, shown = defaults, "(original)"
            else:
                values = [payload if pos in (0, i + 1) else d for i, d in enumerate(defaults)]
                shown = payload
            row = {"n": n, "pos": pos, "payload": shown[:300], "status": None, "len": None, "ms": None,
                   "flow": None, "note": "", "differs": False, "grep": None}
            try:
                fid = sender.send(spec["target"], build(fixed, defaults, values, spec.get("exact")), gate, h, marker_cfg, tool="fuzzer", original=h.req_bytes(spec["base_flow"]) if spec.get("base_flow") else None)
                f = h.get(fid)
                row.update(status=f["status"], len=f["resp_len"], flow=fid,
                           ms=round(f["duration"] * 1000) if f["duration"] is not None else None, note=f["error"] or "")
                if spec.get("grep"):
                    row["grep"] = spec["grep"] in f["resp_body"]["text"]
                if payload is None:
                    JOB["base"] = {"status": f["status"], "len": f["resp_len"]}
                    if f["status"] is None:
                        JOB["rows"].append(row)
                        JOB["done"] += 1
                        JOB["error"] = "The original request got no response (%s), so the run was not started." % (f["error"] or "unknown error")
                        return
                else:
                    row["differs"] = _differs(JOB["base"], f["status"], f["resp_len"]) or bool(row["grep"])
                net_errors = net_errors + 1 if f["status"] is None else 0
                slow = slow + 1 if f["status"] == 429 else 0
            except sender.Blocked as e:
                host = sender.parse_target(spec["target"])[1]
                if not gate.permit_tool(host)[0]:
                    JOB["error"] = str(e)                # paused, rules withdrawn or host out of scope: stop everything
                    return
                row["note"] = str(e)                     # only this payload left the allowed path
            except ValueError as e:
                row["note"] = "Could not be sent: this value makes the request invalid."
                if payload is None:
                    JOB["error"] = str(e)
                    return
            JOB["rows"].append(row)
            JOB["done"] += 1
            if net_errors >= NET_ERRORS_STOP:
                JOB["error"] = "Stopped: %d requests in a row got no response. The target may have blocked you or gone down." % net_errors
                return
            if slow >= SLOW_DOWN_STOP:
                JOB["error"] = "Stopped: the target answered 429 (too many requests) %d times in a row. Lower the speed limit under Scope and rules." % slow
                return
    except Exception as e:
        JOB["error"] = "%s: %s" % (type(e).__name__, e)
    finally:
        h.close()
        JOB["running"] = False


def start(db_path, gate, target, raw, mode, source, grep="", exact=False, marker_cfg="", base_flow=0):
    if JOB["running"]:
        raise RuntimeError("A run is already going.")
    scheme, host, port = sender.parse_target(target)
    p = plan(raw, mode, source)
    if len(p["jobs"]) > MAX_REQUESTS:
        raise ValueError("That makes %d requests. At most %d per run, so shorten the list or mark fewer positions." % (len(p["jobs"]), MAX_REQUESTS))
    ok, why = gate.permit_tool(host)
    if not ok:
        raise sender.Blocked(why)
    JOB.update(running=True, total=len(p["jobs"]) + 1, done=0, rows=[], error="", note="", stop=False, base=None)
    spec = {"target": target, "plan": p, "grep": grep, "exact": exact, "base_flow": base_flow}
    threading.Thread(target=run, args=(db_path, gate, spec, marker_cfg), daemon=True).start()

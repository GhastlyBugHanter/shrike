"""Which assistants outside Shrike are connected, what you have allowed each of them, and YOLO mode.

An agent is approved once, by name, and stays approved until you disconnect it. The name is what the agent says about
itself: this is a list for you to read, not a lock against a program that can read your files (see SECURITY.md).

YOLO mode lets every connected agent use the whole program without asking, except to delete or to
loosen scope and limits. It is turned on by you
alone, and is gone when Shrike closes."""
import json
import os
import re
import threading
import time
import urllib.parse

from .. import access

FILE = os.path.join(access.HOME_DATA, "agents.json")
ALIVE, WAIT, MOST = 50, 40, 200          # seconds without a sign of life, seconds a first call waits, agents kept
WORD = "YOLO"
_lock = threading.RLock()
_seen = {}                               # (name, process) -> what has been heard from it since Shrike started
YOLO = {"on": False, "since": 0.0, "start": False}
NAMELESS = "Unnamed agent"


def clean(name):
    """One line of ordinary letters: the name is shown to you beside an Allow button."""
    s = "".join(c for c in urllib.parse.unquote(str(name or "")) if c.isprintable())
    return " ".join(s.split())[:50] or NAMELESS


def _load():
    try:
        with open(FILE, encoding="utf-8") as f:
            d = json.load(f)
        return {k: v for k, v in d.items() if isinstance(v, dict) and v.get("may") in ("all", "ask", "no")} if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _store(d):
    os.makedirs(os.path.dirname(FILE), exist_ok=True)
    tmp = FILE + ".%d.tmp" % threading.get_ident()
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1)
    os.replace(tmp, FILE)


def may(name):
    """"all" = every tool without asking, "ask" = asks before each send, "no" = disconnected, "" = waits for your answer."""
    with _lock:
        said = _load().get(name.lower(), {}).get("may", "")
    return "all" if YOLO["on"] and said != "no" else said


def seen(headers, tool=""):
    """Notes a sign of life. headers: the request's. Returns the agent's name."""
    name, process, now = clean(headers.get("X-Shrike-Agent")), re.sub(r"[^\w-]", "", headers.get("X-Shrike-Process") or "")[:40], time.time()
    with _lock:
        if (name, process) not in _seen and len(_seen) >= MOST:
            _seen.pop(min(_seen, key=lambda k: _seen[k]["last"]))
        a = _seen.setdefault((name, process), {"first": now, "last": now, "calls": 0, "tool": "", "at": 0})
        a["last"] = now
        a["version"] = clean(headers.get("X-Shrike-Version") or " ") if headers.get("X-Shrike-Version") else ""
        if tool:
            a.update(calls=a["calls"] + 1, tool=str(tool)[:60], at=now)
    return name


def gone(headers):
    with _lock:
        a = _seen.get((clean(headers.get("X-Shrike-Agent")), re.sub(r"[^\w-]", "", headers.get("X-Shrike-Process") or "")[:40]))
        if a:
            a["last"] = 0


def admit(name, wait=None):
    """Returns "all" or "ask" when the agent may go on. Waits a while for your answer. Raises ValueError for the agent to read."""
    end = time.time() + (WAIT if wait is None else wait)
    while True:
        said = may(name)
        if said in ("all", "ask"):
            return said
        if said == "no":
            raise ValueError("The user has disconnected %s from Shrike. Only the user can connect it again, on the page Connect with MCP." % name)
        if time.time() >= end:
            raise ValueError("%s is not approved yet. The user has to click Allow in Shrike, on the page Connect with MCP. Tell them, and make the same call again after that." % name)
        time.sleep(0.25)


def decide(name, answer):
    """Your own click. "all", "ask", "no", or "forget" to be asked again."""
    name = clean(name)
    if answer not in ("all", "ask", "no", "forget"):
        raise ValueError("Unknown answer.")
    with _lock:
        d = _load()
        if answer == "forget":
            d.pop(name.lower(), None)
            for k in [k for k in _seen if k[0].lower() == name.lower()]:
                del _seen[k]
        else:
            d[name.lower()] = {"name": name, "may": answer, "at": time.time()}
        _store(d)


def yolo(on, word="", start=False):
    if on and not start and str(word).strip().upper() != WORD:
        raise ValueError("Write %s to turn it on." % WORD)
    YOLO.update(on=bool(on), since=time.time() if on else 0.0, start=bool(on and start))


def waiting():
    return sum(1 for a in view()["agents"] if not a["may"] and a["here"])


def view():
    """Everything known, one row per name, those that are connected first."""
    now, rows = time.time(), {}
    with _lock:
        for (name, _), a in sorted(_seen.items(), key=lambda x: x[1]["last"]):
            r = rows.setdefault(name.lower(), {"name": name, "calls": 0, "first": a["first"], "tool": "", "at": 0, "copies": 0, "last": 0, "version": ""})
            r["calls"] += a["calls"]
            r["copies"] += now - a["last"] < ALIVE
            r["first"], r["last"], r["version"] = min(r["first"], a["first"]), max(r["last"], a["last"], a["at"]), a["version"] or r["version"]
            if a["at"] >= r["at"]:
                r["tool"], r["at"] = a["tool"], a["at"]
        for k, v in _load().items():
            rows.setdefault(k, {"name": clean(v.get("name") or k), "calls": 0, "first": 0, "tool": "", "at": 0, "copies": 0, "last": 0, "version": ""})
    out = [dict(r, may=may(r["name"]), here=r["copies"] > 0) for r in rows.values()]
    return {"agents": sorted(out, key=lambda r: (not r["here"], r["name"].lower())), "yolo": dict(YOLO)}

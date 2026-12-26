"""Every function of the program, for an agent in YOLO mode. Each is the same call that Shrike's own pages make, so an agent
can do what you can do in the window, with the same checks.

DELETES always wait for your own click, and so does everything that would let traffic reach more than your program allows: see
locked(). Those are the safety net for an agent that is wrong, or that has been tricked. CLOSED holds what an agent never gets: the answers to its own questions, and the
ways to become the window."""
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from .. import access
from ..poc import server as poc
from ..scope.gate import host_rows

MOST = 120_000
# name -> (what it does, its fields). GET functions only read.
READS = {
    "status": ("What is running right now", ""), "overview": ("The radar's front page", ""), "log": ("The program's own log", ""),
    "programs": ("Bug bounty programs the radar knows", "q, platform, open=1, bounty=1"), "program": ("One program with its scope", "platform, pid"),
    "brief": ("The stored program page", ""), "background": ("Does the radar run while Shrike is closed?", ""),
    "scope": ("Scope, rules, limits, exceptions and rights", ""), "scope/check": ("Is an address in scope?", "url"),
    "proxy/status": ("The proxy and the test browsers", ""), "proxy/flows": ("The history, newest first", "q, deep=1, host, method, status, who, tool, since, until, before, after, limit"),
    "proxy/flow": ("One request and its response, nothing hidden", "id, full=1"), "proxy/outside": ("Hosts out of scope that the browser called", "limit"),
    "intercept": ("Intercept: settings and what is held", ""), "rules": ("Rewrite rules", ""), "locks": ("Traffic that is locked against deleting", ""),
    "map/hosts": ("Hosts in the site map", ""), "map": ("The site map of one host", "host"), "passive": ("Automatic notes on stored traffic", "host, all=1"),
    "recon": ("Addresses and names found in scripts", "host"), "surface": ("Functions found in scripts", ""), "coverage": ("The coverage file", ""),
    "watch": ("Script files that are watched", ""), "builds": ("Reports on changed scripts", ""), "builds/report": ("One such report", "name"),
    "instances": ("Sessions", ""), "job": ("Background work", "id or kind"), "workspace": ("Notes, leads and rules of a program", "program"),
    "repeater": ("Saved Repeater requests", ""), "repeater/item": ("One of them with its answers", "id"), "repeater/diff": ("Two responses compared", "a, b"),
    "ws": ("A WebSocket connection", "id, since"), "ws/from-flow": ("Address and headers from the history", "id"),
    "fuzzer/job": ("The Fuzzer's results", "since"), "fuzzer/wordlists": ("Word lists", ""),
    "ab/job": ("The access test's results", ""), "ab/accounts": ("Test accounts with their logins, nothing hidden", ""), "ab/from-flow": ("Login headers from a request", "id"),
    "poc": ("PoC pages and their log", "since"), "poc/file": ("One PoC page", "name"), "callback": ("Callback addresses and calls to them", "token, since"),
    "dom": ("What the DOM monitor has seen", "origin"), "evidence/flow": ("A request prepared for an evidence picture", "id"),
    "chat": ("The chats with Shrike's own Assistant", "conv, since"), "chat/tools": ("The tools of that Assistant", ""), "mcp": ("The page Connect with MCP", ""),
}
CHANGES = {
    "scope": ("Change scope and rules. Only the fields you give", "paused, rate, pace_per=program|host, marker, include[], exclude[], allow[], strict, passthrough[], rules_read, ai{scope,rules,rate,resume}"),
    "scope/activate": ("Choose a program", "platform, pid"), "scope/clear": ("Choose no program", ""),
    "proxy/browser": ("Open a test browser", "profile"), "proxy/label": ("Say who sent a request, or write a note on it", "id, who, note"),
    "intercept/settings": ("Turn Intercept on or off", "on, responses, methods, path, timeout"), "intercept/decide": ("Answer a held request", "id, action=forward|drop, raw"), "intercept/release": ("Let everything held go", ""),
    "rules/save": ("Add or change a rewrite rule", "id, on, where=req-header|req-body|req-path|resp-header|resp-body, match, replace, regex, host, note"), "rules/toggle": ("Turn a rule on or off", "id, on"),
    "repeater/new": ("New Repeater request", "name, target, raw"), "repeater/from-flow": ("From the history to Repeater", "id"), "repeater/save": ("Save it", "id, name, target, raw"),
    "repeater/send": ("Send it", "id, name, target, raw"), "repeater/burst": ("Send it several times at once", "id, name, target, raw, count"),
    "repeater/raw": ("Send the bytes exactly as written, HTTP/1.1", "id, name, target, raw, wait"), "repeater/h2raw": ("The same with HTTP/2", "id, name, target, raw, wait"),
    "ws/connect": ("Open a WebSocket", "url, headers"), "ws/send": ("Send a message on it", "id, text, binary"), "ws/close": ("Close it", "id"),
    "fuzzer/from-flow": ("From the history to the Fuzzer", "id"), "fuzzer/plan": ("Count the requests, send nothing", "raw, mode=sniper|all, source{}"), "fuzzer/run": ("Start the Fuzzer", "target, raw, mode, source{}, grep, exact, flow_id"), "fuzzer/stop": ("Stop it", ""),
    "ab/run": ("Start an access test", "flows, as_id, base_id, check, anon, changing, marker"), "ab/stop": ("Stop it", ""), "ab/account": ("Add or change a test account", "id, name, headers, control, hosts"),
    "ab/refresh-setup": ("How an account's login is renewed", "id, flow_id, token_regex, token_header"), "ab/refresh": ("Renew an account's login", "id"),
    "poc/save": ("Write a PoC page", "name, text"), "poc/open": ("Open an address in a test browser", "url, profile"),
    "callback/start": ("Open the callback tunnel to the internet", ""), "callback/stop": ("Close it", ""), "callback/token": ("New callback address", "label"), "callback/response": ("What an address answers", "token, status, ctype, body"),
    "dom/settings": ("DOM monitor on or off, and its test word", "enabled, canary"), "codec/diff": ("Compare two texts", "a, b"),
    "workspace/rules": ("Write the rules text", "program, text"), "workspace/item": ("Add or change a note", "program, id, kind=lead|avoid|cleanup|saved, text, state, flow_id"), "workspace/check": ("Are these requests ready for a report?", "flows"),
    "workspace/evidence": ("Write an evidence file", "program, flows, title, redact, keep"), "workspace/handover": ("Write a handover file", "program"), "evidence/png": ("Save evidence pictures", "name, pages[]"), "export": ("Save a starter kit for a program", "platform, pid"),
    "coverage/new": ("New coverage file", ""), "coverage/file": ("Choose the coverage file", "file"), "surface/seen": ("Mark new functions as seen", ""), "passive/scan": ("Read stored traffic again", ""),
    "watch/add": ("Watch script files", "pages, hosts, hours"), "watch/switch": ("Watching on or off", "name, on"), "watch/look": ("Look for changes now", "name"),
    "brief/fetch": ("Fetch the program page", ""), "brief/paste": ("Store the program page", "text"), "run": ("Run the radar now", ""), "background": ("Radar while Shrike is closed, on or off", "on"), "test-notis": ("Send a test notice to the phone", ""),
    "locks/add": ("Lock traffic against deleting", "name, host"), "job/stop": ("Stop background work", "id"),
    "instances/start": ("Start a session", "name, copy"), "instances/adopt": ("Take over an older folder as a session", "name, folder"),
    "chat/send": ("Write to Shrike's own Assistant", "conv, text, model, mode=ask|auto"), "chat/stop": ("Stop its answer", ""), "chat/settings": ("Its model and mode", "model, mode"), "chat/rename": ("Rename a chat", "conv, title"), "quit": ("Close Shrike", ""),
}
DELETES = {
    "history/scrub": ("Delete, mask, shrink or move stored traffic", "action=preview|mask|delete|shrink|archive, host, older_hours, mode, session, backup, confirm=DELETE"),
    "locks/remove": ("Unlock traffic, so it can be deleted", "name, confirm=UNLOCK"), "rules/delete": ("Delete a rewrite rule", "id"), "repeater/delete": ("Delete a Repeater request", "id"),
    "ab/account/delete": ("Delete a test account", "id"), "workspace/delete": ("Delete a note", "program, id"), "poc/delete": ("Delete a PoC page", "name"), "poc/clear": ("Empty the PoC log", ""),
    "callback/clear": ("Delete the calls to the callback addresses", ""), "dom/clear": ("Delete what the DOM monitor has seen", ""), "passive/reset": ("Delete the automatic notes", ""), "chat/delete": ("Delete a chat", "conv"),
}
CLOSED = {"scope/answer", "chat/decide", "chat/permission", "chat/tool", "once", "mcp/test", "agents/decide", "agents/yolo", "agents/hello", "agents", "shortcut"}
LOOSER = {"brief/paste": "store a program page, which is what the rules are checked against", "instances/adopt": "take over another folder with its scope", "background": "change what runs while Shrike is closed"}
OFF = ("That needs YOLO mode, which is off. Only the user can turn it on, on the page Connect with MCP in Shrike, after reading what it means. "
       "Do not press them to. The other tools work without it.")


def listing():
    rows = lambda d: "\n".join("- %s: %s.%s" % (k, what.rstrip("."), " Fields: " + fields if fields else "") for k, (what, fields) in d.items())
    return ("Call the tool control with function and fields.\n\nOnly reads (change=false):\n%s\n\nChanges or sends (change=true; what makes scope or limits looser waits for the user's click):\n%s\n\nDeletes (change=true, always waits for the user's click):\n%s"
            % (rows(READS), rows(CHANGES), rows(DELETES)))


def find(args):
    """(function, is it a POST, fields) or ValueError."""
    name = str((args or {}).get("function") or "").strip().strip("/")
    name, change = name[4:] if name.startswith("api/") else name, (args or {}).get("change") is True
    if name in CLOSED:
        raise ValueError("%s is for the user alone." % name)
    if name not in READS and not change:
        change = name in CHANGES or name in DELETES       # there is no reading twin, so it cannot be misunderstood
    if name not in (dict(CHANGES, **DELETES) if change else READS):
        raise ValueError("There is no function called %s. See control_list." % name[:80])
    fields = args.get("fields") or {}
    if not isinstance(fields, dict):
        raise ValueError("fields must be an object.")
    return name, change, fields


def deletes(name, fields):
    return name in DELETES and not (name == "history/scrub" and fields.get("action", "preview") == "preview")


def _some(names, most=8):
    """The first names and how many more there are: a long list must never push the rest of a question out of sight."""
    return ", ".join(x[:80] for x in names[:most]) + (" and %d more" % (len(names) - most) if len(names) > most else "")


def _outside(gate, name, f):
    """What this call would reach outside the program, or ''. The watcher and the test browser are not held to the scope by the
    gate the way the sending tools are, so the question is asked here."""
    if name == "watch/add":
        hosts = [h.strip().lower() for h in str(f.get("hosts") or "").splitlines() if h.strip()]
        far = [h for h in hosts if not gate.in_scope(h)]
        return "fetch scripts from hosts that the program does not list: " + _some(far) if far else ""
    if name == "poc/open":
        url = str(f.get("url") or "").strip()
        try:
            u = urllib.parse.urlsplit(url)
            host, port = (u.hostname or "").lower(), u.port
        except ValueError:
            return "open an address that cannot be read: " + url[:120]
        if not re.fullmatch(r"[!-~]+", url) or "\\" in url or "@" in u.netloc:      # a browser may read these as another host than Python does
            return "open an address that is written in an unusual way: " + url[:120]
        if gate.defined() and gate.in_scope(host, u.path or "/"):
            return ""
        if host in ("127.0.0.1", "localhost") and port == poc.STATE["port"]:
            return "" if gate.d.get("strict") and gate.defined() else "open a page that may call any host, because strict mode is off (with strict mode on, this needs no question)"
        return "open an address outside the program in the test browser: " + (host or "unknown")[:120]
    return ""


def _looser(gate, f):
    """What in these scope settings would let more traffic out than now: a list of words for the question to the user."""
    with gate.lock:
        now, said = dict(gate.d), []
        more = lambda key: [x for x in host_rows(f[key]) if x not in (now.get(key) or [])] if key in f else []
        hosts = [x for x in more("include") if not gate.covered(x)]
        if hosts:
            said.append("add to the scope what the program does not list: " + _some(hosts))
        gone = [x for x in now.get("exclude") or [] if x not in host_rows(f["exclude"])] if "exclude" in f else []
        if gone:
            said.append("remove exceptions: " + _some(gone))
        if more("allow"):
            said.append("allow out of scope in strict mode: " + _some(more("allow")))
        if more("passthrough"):
            said.append("let past the proxy: " + _some(more("passthrough")))
        if "strict" in f and not f["strict"] and now.get("strict"):
            said.append("turn off strict mode")
        try:
            faster = "rate" in f and float(f["rate"]) > float(now["rate"])
        except (TypeError, ValueError):
            faster = False
        if faster and not now["ai"].get("rate"):
            said.append("raise the speed limit from %g to %s per second" % (now["rate"], f["rate"]))
        if f.get("pace_per") == "host" and now.get("pace_per") != "host":
            said.append("count the speed limit per host instead of for the whole program")
        if "paused" in f and not f["paused"] and now.get("paused") and not now["ai"].get("resume"):
            said.append("resume the traffic")
        if f.get("rules_read") and not now.get("rules_read"):
            said.append("confirm the program's rules without quoting them")
        given = [k for k, v in (f["ai"].items() if isinstance(f.get("ai"), dict) else ()) if v is True and not now["ai"].get(k)]
        if given:
            said.append("give assistants more rights: " + ", ".join(map(str, given)))
        return said


def locked(gate, tool, args):
    """(kind, what) when a call in YOLO mode still needs your click, else ("", ""). tool is the tool's own name."""
    if tool == "resume" and gate.d["paused"] and not gate.d["ai"]["resume"]:
        return "change", "resume the traffic"
    if tool == "scope_change" and args.get("rate") is not None:
        return "change", ", ".join(_looser(gate, {"rate": args["rate"]}))
    if tool != "control":
        return "", ""
    name, change, fields = find(args)
    if deletes(name, fields):
        return "delete", DELETES[name][0].lower()
    if not change:
        return "", ""
    what = "; ".join(_looser(gate, fields)) if name == "scope" else LOOSER.get(name, "") or _outside(gate, name, fields)
    return ("change", what) if what else ("", "")


def run(port, name, change, fields):
    """Makes the call as Shrike's own window does."""
    short = {k: ("1" if v is True else v) for k, v in fields.items() if isinstance(v, (str, int, float)) and v is not False}
    query = short if not change else {k: short[k] for k in ("id", "platform", "pid", "program") if k in short}
    url = "http://127.0.0.1:%d/api/%s%s" % (port, name, "?" + urllib.parse.urlencode(query) if query else "")
    req = urllib.request.Request(url, data=json.dumps(fields).encode("utf-8") if change else None, method="POST" if change else "GET",
                                 headers={"X-Shrike": "1", "X-Shrike-Key": access.WINDOW[0], "Content-Type": "application/json"})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=170) as r:
            text = r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            said = json.loads(e.read().decode("utf-8")).get("error")
        except (ValueError, AttributeError):
            said = ""
        raise ValueError(said or "Shrike answered %s." % e.code)
    except OSError as e:
        raise ValueError("Shrike did not answer in time (%s). It may still be working on it." % type(e).__name__)
    return text if len(text) <= MOST else text[:MOST] + "\n[cut: %d characters in all. Ask for less.]" % len(text)

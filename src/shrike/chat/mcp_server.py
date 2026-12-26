"""shrike's MCP server for Claude Code (stdio). Standard library only; started by Claude Code from chat-mcp.json.

It only relays to the running Shrike app on 127.0.0.1, where every tool and every safety check lives.
The "approve" tool is Claude Code's permission prompt: it asks the user in Shrike's chat and waits."""
import json
import os
import re
import secrets
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))   # also runs as a plain file
from shrike import access, paths
from shrike.chat.toollist import TOOLS

URL = os.environ.get("SHRIKE_URL", "http://127.0.0.1:%d" % paths.APP_PORT).rstrip("/")
if not re.fullmatch(r"http://(127\.0\.0\.1|localhost):\d{1,5}", URL):
    sys.exit("SHRIKE_URL must be an address on this computer, such as http://127.0.0.1:%d." % paths.APP_PORT)      # the key is sent there
APPROVE = {"name": "approve", "description": "Permission prompt: asks the user in Shrike whether a tool may run.",
           "inputSchema": {"type": "object", "properties": {"tool_name": {"type": "string"}, "input": {"type": "object"},
                                                             "tool_use_id": {"type": "string"}}, "required": ["tool_name"]}}


OPEN = urllib.request.build_opener(urllib.request.ProxyHandler({})).open       # never through a proxy: the key goes to this computer only
CHAT_KEY = os.environ.get("SHRIKE_CHAT_KEY", "")            # set only when Shrike's own chat started this
ME = {"name": os.environ.get("SHRIKE_AGENT", ""), "version": "", "process": secrets.token_hex(8)}      # how Shrike lists this agent
OFF = "Shrike is not running. Start Shrike and try again."


def _tools():
    """The same list whether Shrike is running or not."""
    return TOOLS


def _status(port):
    try:
        with OPEN(urllib.request.Request("http://127.0.0.1:%d/api/status" % port, headers={"X-Shrike-Key": access.tool_key()}), timeout=1) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


def sessions():
    """[{session, port, running, program, paused}] - the main session is called main."""
    folder, found = os.path.join(paths.home(), "data", "instances"), [("main", paths.APP_PORT)]
    try:
        for n in sorted(os.listdir(folder)):
            try:
                with open(os.path.join(folder, n, "instance.json"), encoding="utf-8") as f:
                    found.append((n, paths.APP_PORT + 10 * int(json.load(f)["slot"])))
            except (OSError, ValueError, KeyError, TypeError):
                pass
    except OSError:
        pass
    out = []
    for n, port in found:
        st = _status(port)
        out.append({"session": n, "port": port, "running": bool(st), "program": (st or {}).get("scope", ""), "paused": bool((st or {}).get("paused"))})
    return out


def base_url(session):
    """Which Shrike a call goes to. With several running it must be said, so nothing lands on the wrong program."""
    if not session and "SHRIKE_URL" in os.environ:
        return URL, ""
    have = sessions()
    if session:
        session = "main" if str(session).strip().lower() == "huvud" else session        # an older name
        hit = next((s for s in have if s["session"].lower() == str(session).strip().lower()), None)
        if not hit:
            return "", "Unknown session: %s. There are: %s." % (session, ", ".join(s["session"] for s in have))
        return ("http://127.0.0.1:%d" % hit["port"], "") if hit["running"] else ("", "The session %s is not running." % hit["session"])
    up = [s for s in have if s["running"]]
    if not up:
        return "", OFF
    if len(up) > 1:
        return "", "Several sessions are running. Say which session: " + ", ".join("%s (%s)" % (s["session"], s["program"] or "no program") for s in up)
    return "http://127.0.0.1:%d" % up[0]["port"], ""


def _me():
    return {"X-Shrike-Agent": urllib.parse.quote(ME["name"][:60]), "X-Shrike-Version": urllib.parse.quote(ME["version"][:40]), "X-Shrike-Process": ME["process"]}


def hello(bye=False):
    """Tells every running Shrike that this agent is connected, so the user can see it before its first call."""
    for s in sessions():
        if s["running"]:
            try:
                OPEN(urllib.request.Request("http://127.0.0.1:%d/api/agents/hello" % s["port"], data=b"", method="POST",
                                            headers=dict(_me(), **{"X-Shrike": "1", "X-Shrike-Key": access.tool_key()}, **({"X-Shrike-Bye": "1"} if bye else {}))), timeout=2).close()
            except Exception:
                pass


def _keep_telling(stop):
    while not stop.is_set():
        hello()
        stop.wait(20)


def call(path, payload=None, timeout=60, url=None):
    data = json.dumps(payload or {}).encode("utf-8") if payload is not None else None
    req = urllib.request.Request((url or URL) + path, data=data, method="POST" if data is not None else "GET",
                                 headers={"X-Shrike": "1", "X-Shrike-Key": CHAT_KEY if CHAT_KEY and (url or URL) == URL else access.tool_key(), "Content-Type": "application/json", **_me()})
    try:
        with OPEN(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode("utf-8"))
        except Exception:
            return {"error": "Shrike answered %s" % e.code}
    except Exception as e:
        return {"error": OFF if isinstance(getattr(e, "reason", None), ConnectionRefusedError) else "Shrike did not answer (%s)." % e}


def reply(msg_id, result=None, error=None):
    out = {"jsonrpc": "2.0", "id": msg_id}
    if error is not None:
        out["error"] = {"code": -32603, "message": error}
    else:
        out["result"] = result
    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main():
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    stop, told = threading.Event(), False
    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        method, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        if mid is None:
            continue                                   # notifications need no answer
        if method == "initialize":
            info = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
            ME["name"], ME["version"] = ME["name"] or str(info.get("title") or info.get("name") or ""), str(info.get("version") or "")
            if not CHAT_KEY and not told and ME["name"] != "Shrike's own test":
                told = True
                threading.Thread(target=_keep_telling, args=(stop,), daemon=True).start()
            reply(mid, {"protocolVersion": params.get("protocolVersion") or "2025-06-18",
                        "capabilities": {"tools": {}}, "serverInfo": {"name": "shrike", "version": "1"}})
        elif method == "ping":
            reply(mid, {})
        elif method == "tools/list":
            reply(mid, {"tools": _tools() + [APPROVE]})
        elif method == "tools/call":
            name, args = params.get("name"), params.get("arguments") or {}
            if name == "approve":
                got = call("/api/chat/permission", {"tool_name": args.get("tool_name"), "input": args.get("input") or {}}, timeout=960)
                if got.get("allow"):
                    text = json.dumps({"behavior": "allow", "updatedInput": args.get("input") or {}})
                else:
                    text = json.dumps({"behavior": "deny", "message": got.get("message") or got.get("error") or "Refused."})
                reply(mid, {"content": [{"type": "text", "text": text}]})
                continue
            args = dict(args)
            session = args.pop("session", "")
            if name == "session_list":
                reply(mid, {"content": [{"type": "text", "text": json.dumps(sessions(), ensure_ascii=False)}], "isError": False})
                continue
            url, why = base_url(session)
            if why:
                reply(mid, {"content": [{"type": "text", "text": why}], "isError": True})
                continue
            got = call("/api/chat/tool", {"name": name, "arguments": args}, timeout=180, url=url)
            if "text" in got:
                reply(mid, {"content": [{"type": "text", "text": got["text"]}], "isError": False})
            else:
                reply(mid, {"content": [{"type": "text", "text": got.get("error") or "Unknown error."}], "isError": True})
        else:
            reply(mid, error="Unknown method: %s" % method)
    stop.set()
    if told:
        hello(bye=True)


if __name__ == "__main__":
    main()

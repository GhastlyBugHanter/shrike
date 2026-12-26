"""The MCP page: ready settings for this computer, a real connection test, and what an assistant may do."""
import json
import os
import subprocess

from . import agents, control, runner
from .consent import SENDS
from .toollist import TOOLS

SERVER = os.path.join(runner.HERE, "mcp_server.py")
READS = {t.rsplit("__", 1)[-1] for t in runner.READ_TOOLS} - {"pause", "job_stop"} | {"control_list"}


def _env():
    return {"SHRIKE_HOME": os.environ["SHRIKE_HOME"]} if os.environ.get("SHRIKE_HOME", "").strip() else {}


def _quote(s):
    return '"%s"' % s if " " in s or "\\" in s else s


def settings():
    """The same command in the shapes that assistants want it."""
    exe, args, env = runner._python(), ["-I", SERVER], _env()
    one = {"command": exe, "args": args}
    if env:
        one["env"] = env
    yaml = ["mcp_servers:", "  shrike:", "    command: " + json.dumps(exe), "    args:"] + ["      - " + json.dumps(a) for a in args]
    if env:
        yaml += ["    env:"] + ["      %s: %s" % (k, json.dumps(v)) for k, v in env.items()]
    code = ["claude", "mcp", "add", "--scope", "user", "shrike"] + [x for k, v in env.items() for x in ("-e", _quote("%s=%s" % (k, v)))]
    return {"json": json.dumps({"mcpServers": {"shrike": one}}, indent=2, ensure_ascii=False), "yaml": "\n".join(yaml),
            "code": " ".join(code + ["--", _quote(exe), "-I", _quote(SERVER)])}


def kind(name):
    return "yolo" if name == "control" else "sends" if name in SENDS else "reads" if name in READS else "changes"


def view():
    return {"settings": settings(), **agents.view(), "functions": len(control.READS) + len(control.CHANGES) + len(control.DELETES),
            "tools": [{"name": t["name"], "what": t["description"].split(". ")[0].rstrip(".") + ".", "kind": kind(t["name"])} for t in TOOLS]}


def test(timeout=25):
    """Starts the server the way an assistant does, with the same command, and asks for the tools and the status."""
    ask = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
           {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "session_list", "arguments": {}}}]
    env = {k: v for k, v in os.environ.items() if not k.startswith("SHRIKE_") and k != "PYTHONPATH"}
    env.update(_env(), SHRIKE_AGENT="Shrike's own test")
    try:
        got = subprocess.run([runner._python(), "-I", SERVER], input="".join(json.dumps(a) + "\n" for a in ask).encode("utf-8"), env=env,
                             capture_output=True, timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        lines = {d.get("id"): d.get("result") or {} for d in map(json.loads, got.stdout.decode("utf-8", "replace").splitlines())}
        tools = [t["name"] for t in lines[2]["tools"] if t["name"] != "approve"]
        running = [s for s in json.loads(lines[3]["content"][0]["text"]) if s["running"]]
    except subprocess.TimeoutExpired:
        raise RuntimeError("The test took too long and was stopped.")
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        raise RuntimeError("The MCP server did not start as it should.")
    if not running:
        raise RuntimeError("The MCP server starts, but does not find a running Shrike.")
    return {"tools": len(tools), "sessions": [s["session"] for s in running]}

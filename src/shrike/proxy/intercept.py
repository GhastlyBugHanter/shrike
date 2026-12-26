"""Stop and edit: the proxy holds matching requests (and, if asked, responses) until you send, change or drop them.

Only traffic to hosts inside the active scope is ever held, so the rest of the browser keeps working. A held
item that nobody answers is sent on unchanged after the timeout, so a page never hangs for good. The proxy
thread waits on an asyncio future; the app thread answers it through the proxy's own event loop."""
import asyncio
import json
import os
import re
import threading
import time

from .. import net
from ..repeater.sender import parse_raw

MAX_EDIT = 1024 * 1024        # bodies larger than this are held but cannot be edited as text
DEFAULTS = {"on": False, "responses": False, "methods": "", "path": "", "timeout": 180}


class Intercept:
    def __init__(self, path=None):
        self.path, self.lock = path, threading.Lock()
        self.d = dict(DEFAULTS)
        self.items, self.seq = {}, 0
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    self.d.update({k: v for k, v in json.load(f).items() if k in DEFAULTS})
            except (OSError, ValueError):
                pass
        self.d["on"] = False          # never start holding traffic by surprise after a restart

    # -- settings ------------------------------------------------------------------
    def settings(self):
        with self.lock:
            return dict(self.d)

    def save(self, data):
        with self.lock:
            if "on" in data:
                self.d["on"] = bool(data["on"])
            if "responses" in data:
                self.d["responses"] = bool(data["responses"])
            if "methods" in data:
                self.d["methods"] = ",".join(m for m in re.split(r"[\s,]+", str(data["methods"]).upper()) if re.fullmatch(r"[A-Z]{1,12}", m))
            if "path" in data:
                self.d["path"] = str(data["path"]).strip()[:200]
            if "timeout" in data:
                try:
                    self.d["timeout"] = int(min(max(float(data["timeout"]), 10), 900))
                except (TypeError, ValueError):
                    raise ValueError("The time limit must be a number of seconds.")
            off = not self.d["on"]
            if self.path:
                tmp = self.path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(self.d, f, indent=2)
                os.replace(tmp, self.path)
            out = dict(self.d)
        if off:
            self.release_all()        # switching off lets everything that waits go on unchanged
        return out

    # -- which traffic is held ------------------------------------------------------
    def wants(self, flow, gate, kind):
        d = self.d
        if not d["on"] or gate is None or not gate.defined() or gate.paused:
            return False
        if kind == "response" and not d["responses"]:
            return False
        req = flow.request
        if not gate.in_scope(req.pretty_host, req.path):
            return False
        if d["methods"] and req.method.upper() not in d["methods"].split(","):
            return False
        if d["path"] and d["path"].lower() not in req.path.lower():
            return False
        return True

    # -- the proxy side ----------------------------------------------------------------
    async def hold(self, flow, kind):
        """Waits for a decision. Returns ("forward", raw or None) or ("drop", None)."""
        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        msg = flow.request if kind == "request" else flow.response
        raw, editable = to_raw(flow, kind)
        with self.lock:
            self.seq += 1
            item_id = self.seq
            self.items[item_id] = {"id": item_id, "kind": kind, "ts": time.time(), "method": flow.request.method,
                                   "host": flow.request.pretty_host, "path": flow.request.path,
                                   "status": flow.response.status_code if kind == "response" else None,
                                   "raw": raw, "editable": editable, "size": len(msg.raw_content or b""),
                                   "_fut": fut, "_loop": loop}
            timeout = self.d["timeout"]
        try:
            return await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            return ("forward", None)
        finally:
            with self.lock:
                self.items.pop(item_id, None)

    # -- the app side -------------------------------------------------------------------
    def list(self):
        with self.lock:
            now = time.time()
            return [dict({k: v for k, v in i.items() if not k.startswith("_")}, age=round(now - i["ts"]))
                    for i in sorted(self.items.values(), key=lambda x: x["id"])]

    def decide(self, item_id, action, raw=None):
        with self.lock:
            item = self.items.get(item_id)
        if not item:
            raise KeyError("That request is no longer waiting (sent, dropped or timed out).")
        if action not in ("forward", "drop"):
            raise ValueError("Unknown choice.")
        if action == "forward" and raw is not None:
            if raw.replace("\r\n", "\n").strip() == item["raw"].replace("\r\n", "\n").strip():
                raw = None            # nothing changed
            elif not item["editable"]:
                raise ValueError("The body is binary or too large to change here. Send it unchanged or drop it.")
            else:
                check(raw, item["kind"])   # refuse a malformed edit while it can still be fixed
        result = (action, raw)
        item["_loop"].call_soon_threadsafe(lambda: item["_fut"].done() or item["_fut"].set_result(result))

    def release_all(self):
        with self.lock:
            items = list(self.items.values())
        for item in items:
            item["_loop"].call_soon_threadsafe(lambda i=item: i["_fut"].done() or i["_fut"].set_result(("forward", None)))
        return len(items)


# ---- text form of a held message ----------------------------------------------------------
def _body_text(msg):
    raw = msg.raw_content or b""
    if not raw:
        return "", True
    try:
        data = net.content(msg)
    except Exception:
        return "", False
    if len(data) > MAX_EDIT or b"\x00" in data[:4000]:
        return "", False
    try:
        return data.decode("utf-8"), True
    except UnicodeDecodeError:
        return "", False


def to_raw(flow, kind):
    msg = flow.request if kind == "request" else flow.response
    if kind == "request":
        first = "%s %s HTTP/1.1" % (msg.method, msg.path)
    else:
        first = "HTTP/1.1 %d %s" % (msg.status_code, msg.reason or "")
    lines = [first.rstrip()] + ["%s: %s" % (k, v) for k, v in msg.headers.items(multi=True) if not k.startswith(":")]
    body, editable = _body_text(msg)
    if not editable:
        body = "[%s body, %d bytes, sent unchanged]" % ("binary" if msg.raw_content else "empty", len(msg.raw_content or b""))
    return "\n".join(lines) + "\n\n" + body, editable


def _parse_response(raw):
    text = raw.replace("\r\n", "\n").lstrip("\n")
    head, _, body = text.partition("\n\n")
    lines = head.split("\n")
    m = re.match(r"^HTTP/[\d.]+\s+(\d{3})(?:\s+(.*))?$", lines[0].strip())
    if not m:
        raise ValueError("The first line must look like: HTTP/1.1 200 OK")
    headers = []
    for ln in lines[1:]:
        if ln.strip():
            if ":" not in ln:
                raise ValueError("This header line has no colon: " + ln[:80])
            k, v = ln.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return int(m.group(1)), (m.group(2) or "").strip(), headers, body


def check(raw, kind):
    if kind == "request":
        method, path, _, _ = parse_raw(raw)
        if not path.startswith("/") and path != "*":
            raise ValueError("The path must start with /. The host cannot be changed here. Use Repeater for another target.")
    else:
        _parse_response(raw)


def apply(flow, kind, raw, gate):
    """Writes an edited text back into the held message. Raises ValueError if it cannot be used."""
    from mitmproxy.http import Headers
    check(raw, kind)
    msg = flow.request if kind == "request" else flow.response
    if kind == "request":
        method, path, headers, body = parse_raw(raw)
        if gate is not None and not gate.in_scope(flow.request.pretty_host, path):
            raise ValueError("The changed path is out of scope.")
        msg.method, msg.path = method, path
        if msg.http_version.startswith("HTTP/2") or msg.http_version.startswith("HTTP/3"):
            headers = [(k, v) for k, v in headers if k.lower() != "host"]   # the authority stays the connection's own
    else:
        status, reason, headers, body = _parse_response(raw)
        msg.status_code = status
        if not msg.http_version.startswith("HTTP/2") and not msg.http_version.startswith("HTTP/3"):
            msg.reason = reason or msg.reason
    headers = [(k, v) for k, v in headers if k.lower() not in ("content-length", "transfer-encoding")]
    msg.headers = Headers([(k.encode("latin-1", "replace"), v.encode("latin-1", "replace")) for k, v in headers])
    msg.content = body.encode("utf-8")      # encoded again per Content-Encoding; mitmproxy sets Content-Length from it

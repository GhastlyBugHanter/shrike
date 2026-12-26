"""WebSocket Repeater: open a WebSocket through Shrike's rules, send your own messages, read the replies live.

The connection checks scope on connect, carries the User-Agent marker, and waits for the program's pace before
every message you send. The handshake and every message in both directions are stored in the history, as one
exchange with its WebSocket messages, so they can be used as evidence later."""
import base64
import os
import socket
import ssl
import threading
import time
import urllib.parse
import uuid

from .. import net
from ..scope.gate import Blocked
from .sender import ready

MAX_MSG = 1024 * 1024
SESSIONS = {}
_lock = threading.Lock()


def parse_url(url):
    u = urllib.parse.urlsplit(url.strip())
    if u.scheme not in ("ws", "wss") or not u.hostname:
        raise ValueError("The address must start with wss:// or ws://")
    port = u.port or (443 if u.scheme == "wss" else 80)
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    return u.scheme, u.hostname.lower(), port, path


def parse_headers(text):
    out = []
    for ln in (text or "").replace("\r\n", "\n").split("\n"):
        if ln.strip():
            if ":" not in ln:
                raise ValueError("This header line has no colon: " + ln[:80])
            k, v = ln.split(":", 1)
            if k.strip().lower() not in ("host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version",
                                         "sec-websocket-extensions", "content-length"):
                out.append((k.strip(), v.strip()))
    return out


def from_flow(f):
    """URL, headers and the messages you sent, from a WebSocket exchange in the history."""
    scheme = "wss" if f["scheme"] == "https" else "ws"
    default = (scheme == "wss" and f["port"] == 443) or (scheme == "ws" and f["port"] == 80)
    url = "%s://%s%s%s" % (scheme, f["host"], "" if default else ":%d" % f["port"], f["path"])
    skip = ("host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions", "content-length")
    headers = "\n".join("%s: %s" % (k, v) for k, v in f["req_headers"] if not k.startswith(":") and k.lower() not in skip)
    sent = [m["text"] for m in f.get("ws") or [] if m["from_client"] and not m["binary"]]
    return {"url": url, "headers": headers, "sent": sent[-200:]}


def connect(url, header_text, gate, history, default_marker="", db_path=""):
    from wsproto import ConnectionType, WSConnection
    from wsproto.events import AcceptConnection, RejectConnection, Request
    from wsproto.utilities import ProtocolError
    scheme, host, port, path = parse_url(url)
    ok, why = gate.permit_tool(host, path.split("?")[0])
    if not ok:
        raise Blocked(why)
    headers = parse_headers(header_text)
    marker = gate.marker or default_marker
    from ..scope.gate import marker_header
    own = marker_header(marker)           # 'X-Name: value' markers go out as a header of their own
    if own:
        marker = ""
        headers = [(k, v) for k, v in headers if k.lower() != own[0].lower()] + [own]
    ua = next((v for k, v in headers if k.lower() == "user-agent"), "")
    headers = [(k, v) for k, v in headers if k.lower() != "user-agent"]
    if marker and marker not in ua:
        ua = (ua + " " + marker).strip()
    if ua:
        headers.append(("User-Agent", ua))
    named = gate.aims_at_excluded(host, "GET %s HTTP/1.1\n" % path + "\n".join("%s: %s" % h for h in headers))
    if named:
        raise Blocked("The request points to %s, which is on the list of exceptions that must never be touched." % named)

    def connect():
        s = net.check(socket.create_connection((host, port), timeout=20))
        if scheme == "wss":
            ctx = ssl.create_default_context()
            ctx.set_alpn_protocols(["http/1.1"])
            s = ctx.wrap_socket(s, server_hostname=host)
        return s
    sock = ready(gate, host, connect, lambda s: s.close())
    ws = WSConnection(ConnectionType.CLIENT)
    authority = host if port in (80, 443) else "%s:%d" % (host, port)
    # The sub-protocols go to wsproto by name: it refuses an answer that picks one it was not told about.
    subs = [x.strip() for k, v in headers if k.lower() == "sec-websocket-protocol" for x in v.split(",") if x.strip()]
    extra = [(k.encode("latin-1", "replace"), v.encode("latin-1", "replace")) for k, v in headers if k.lower() != "sec-websocket-protocol"]
    try:
        sock.sendall(ws.send(Request(host=authority, target=path, subprotocols=subs, extra_headers=extra)))
    except ProtocolError as e:
        sock.close()
        raise ValueError("The address or a header cannot be used: %s" % e)
    status, resp_headers, error, t0, early = None, [], "", time.time(), []
    sock.settimeout(20)
    accepted = False
    while not accepted and not error:
        data = sock.recv(65536)
        if not data:
            error = "The server closed before the handshake was finished."
            break
        try:
            ws.receive_data(data)
            events = list(ws.events())
        except ProtocolError as e:
            error = "The server's answer is not a valid WebSocket handshake: %s" % e
            break
        for ev in events:
            if isinstance(ev, AcceptConnection):
                accepted, status = True, 101
                resp_headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in ev.extra_headers]
                if ev.subprotocol:
                    resp_headers.append(("Sec-WebSocket-Protocol", ev.subprotocol))
            elif isinstance(ev, RejectConnection):
                status = ev.status_code
                resp_headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in ev.headers]
                error = "The server refused the WebSocket connection (%s)." % ev.status_code
            elif accepted:
                early.append(ev)          # a first message that came together with the handshake
    uid = "ws-" + uuid.uuid4().hex
    req_headers = [("Host", authority)] + headers + [("Upgrade", "websocket"), ("Connection", "Upgrade")]
    history.save(uid, "ws-repeater", "GET", "https" if scheme == "wss" else "http", host, port, path, "HTTP/1.1",
                 req_headers, b"", status=status, resp_headers=resp_headers, resp_body=b"", duration=time.time() - t0,
                 error=error, ts=t0)
    if not accepted:
        sock.close()
        raise ValueError(error)
    sid = uuid.uuid4().hex[:12]
    s = {"id": sid, "url": url, "host": host, "uid": uid, "flow_id": history.id_of(uid), "sock": sock, "ws": ws,
         "open": True, "messages": [], "error": "", "lock": threading.Lock(), "gate": gate, "db_path": db_path}
    with _lock:
        SESSIONS[sid] = s
    threading.Thread(target=_reader, args=(s, db_path, early), daemon=True).start()
    return sid


def _record(s, db_path, from_client, text, is_text=True):
    s["messages"].append({"n": len(s["messages"]) + 1, "ts": time.time(), "out": from_client, "text": text, "text_msg": is_text})
    if db_path:
        from ..proxy.history import History
        h = History(db_path)
        try:
            h.save_ws(s["uid"], from_client, is_text, text.encode("utf-8") if is_text else bytes.fromhex(text), time.time())
        finally:
            h.close()


def _reader(s, db_path, early=()):
    from wsproto.events import BytesMessage, CloseConnection, Ping, TextMessage
    buf_text, buf_bytes = [], []
    sock, ws = s["sock"], s["ws"]
    sock.settimeout(None)
    try:
        while s["open"]:
            if early:
                events, early = early, ()
            else:
                data = sock.recv(65536)
                if not data:
                    break
                ws.receive_data(data)
                events = ws.events()
            for ev in events:
                if isinstance(ev, TextMessage):
                    buf_text.append(ev.data)
                    if ev.message_finished:
                        _record(s, db_path, False, "".join(buf_text)[:MAX_MSG])
                        buf_text = []
                elif isinstance(ev, BytesMessage):
                    buf_bytes.append(bytes(ev.data))
                    if ev.message_finished:
                        _record(s, db_path, False, b"".join(buf_bytes)[:MAX_MSG].hex(), False)
                        buf_bytes = []
                elif isinstance(ev, Ping):
                    with s["lock"]:
                        sock.sendall(ws.send(ev.response()))
                elif isinstance(ev, CloseConnection):
                    s["error"] = s["error"] or "The server closed (%s)." % " ".join(x for x in ("code %s" % ev.code, ev.reason or "") if x)
                    try:
                        with s["lock"]:
                            sock.sendall(ws.send(ev.response()))
                    except Exception:
                        pass
                    s["open"] = False
    except Exception as e:
        if s["open"]:
            s["error"] = "%s: %s" % (type(e).__name__, e)
    s["open"] = False
    try:
        sock.close()
    except Exception:
        pass


def send(sid, text, binary=False):
    from wsproto.events import BytesMessage, TextMessage
    s = SESSIONS.get(sid)
    if not s or not s["open"]:
        raise ValueError("The connection is not open.")
    if len(text.encode("utf-8")) > MAX_MSG:
        raise ValueError("The message is too large (at most 1 MB).")
    gate = s["gate"]
    if gate.paused:
        raise Blocked("All traffic is paused.")
    gate.wait(s["host"])
    if binary:
        try:
            payload = bytes.fromhex(text.replace(" ", ""))
        except ValueError:
            raise ValueError("Write a binary message as hex, e.g. 0a1b2c.")
        frame = BytesMessage(data=payload)
    else:
        frame = TextMessage(data=text)
    # Logged before it leaves, or a quick reply could stand before the message it answers.
    _record(s, s.get("db_path"), True, text if not binary else payload.hex(), not binary)
    try:
        with s["lock"]:
            s["sock"].sendall(s["ws"].send(frame))
    except Exception:
        s["error"] = "The connection broke while sending, so the last message may not have arrived."
        raise


def close(sid):
    from wsproto.events import CloseConnection
    s = SESSIONS.get(sid)
    if not s:
        return
    if s["open"]:
        s["error"] = "You disconnected."
        try:
            with s["lock"]:
                s["sock"].sendall(s["ws"].send(CloseConnection(code=1000)))
        except Exception:
            pass
    s["open"] = False
    try:
        s["sock"].close()
    except Exception:
        pass


def view(sid, since=0):
    s = SESSIONS.get(sid)
    if not s:
        return None
    return {"id": sid, "url": s["url"], "open": s["open"], "error": s["error"], "flow_id": s["flow_id"],
            "messages": s["messages"][since:since + 1000]}

"""HTTP/2 raw send: headers and body exactly as written (content-length / transfer-encoding kept).

For HTTP/2-downgrade smuggling DETECTION only (H2.CL / H2.TE timing on your own connection). Same scope gate,
pacing, program marker header and shared history as the repeater. Pseudo-headers are built from the first line
and Host; every other header line goes out unchanged (names lower-cased, as HTTP/2 requires).
"""
import re
import time
import uuid

from ..scope.gate import marker_header
from .sender import Blocked, parse_target, ready
from . import h2send

MAX_WAIT = 30
NEVER = {"host"}   # becomes :authority


def build(raw, gate, default_marker=""):
    text = re.sub(r"(?<!\r)\n", "\r\n", raw.lstrip("\r\n"))
    head, sep, body = text.partition("\r\n\r\n")
    if not sep:
        raise ValueError("H2 raw send needs a blank line after the headers.")
    lines = head.split("\r\n")
    m = re.match(r"^(\S+)\s+(\S+)\s+HTTP/2(\.0)?$", lines[0].strip(), re.I)
    if not m:
        raise ValueError("First line must look like: POST /path HTTP/2")
    headers = []
    for ln in lines[1:]:
        if ":" not in ln:
            raise ValueError("Header line without colon: " + ln[:80])
        k, v = ln.split(":", 1)
        headers.append((k.strip(), v.strip()))
    if not any(k.lower() == "host" for k, _ in headers):
        raise ValueError("H2 raw send needs a Host line (used as :authority).")
    marker = gate.marker or default_marker
    mh = marker_header(marker)
    if mh and not any(k.lower() == mh[0].lower() for k, _ in headers):
        headers.append(mh)
    if marker and not mh and not any(k.lower() == "user-agent" and marker in v for k, v in headers):
        at = next((i for i, (k, _) in enumerate(headers) if k.lower() == "user-agent"), None)
        if at is None:
            headers.append(("User-Agent", marker))
        else:
            headers[at] = (headers[at][0], (headers[at][1] + " " + marker).strip())
    return m.group(1).upper(), m.group(2), headers, body.encode("latin-1")


def send_h2raw(target, raw, gate, history, default_marker="", wait=10, tool="h2raw"):
    scheme, host, port = parse_target(target)
    method, path, headers, body = build(raw, gate, default_marker)
    ok, why = gate.permit_tool(host, path)
    if not ok:
        raise Blocked(why)
    named = gate.aims_at_excluded(host, raw)
    if named:
        raise Blocked("The request points to %s, which is on the list of exceptions that must never be touched." % named)
    wait = max(1, min(int(wait or 10), MAX_WAIT))
    uid, t0 = "h2raw-" + uuid.uuid4().hex, time.time()
    authority = next(v for k, v in headers if k.lower() == "host")
    hdrs = [(b":method", method.encode()), (b":authority", authority.encode("latin-1")), (b":scheme", b"https"),
            (b":path", path.encode("latin-1"))]
    hdrs += [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers if k.lower() not in NEVER]
    status = resp_headers = None
    resp_body, error, timed_out = b"", "", False
    sock = conn = None
    try:
        sock, conn = ready(gate, host, lambda: h2send._connect(scheme, host, port), lambda c: c[0].close())
        sid = conn.get_next_available_stream_id()
        streams = {sid: {"body": b"", "done": False}}
        conn.send_headers(sid, hdrs, end_stream=not body)
        if body:
            conn.send_data(sid, body, end_stream=True)
        t0 = time.time()
        sock.sendall(conn.data_to_send())
        gate.sent(host)
        h2send._pump(sock, conn, streams, until=lambda: streams[sid]["done"], limit=wait)
        timed_out = not streams[sid]["done"]
        status, resp_headers, resp_body, error, _ = h2send._result(streams[sid], t0)
    except Blocked:
        raise
    except h2send.NoH2 as e:
        raise ValueError(str(e))
    except Exception as e:
        error = "%s: %s" % (type(e).__name__, e)
    finally:
        try:
            if conn is not None:
                conn.close_connection()
                sock.sendall(conn.data_to_send())
        except Exception:
            pass
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass
    took = time.time() - t0
    if timed_out:
        error = (error + " " if error else "") + "no complete response within %.1fs" % took
    history.save(uid, tool, method, scheme, host, port, path, "HTTP/2", headers, body, status=status,
                 resp_headers=resp_headers, resp_body=resp_body, duration=took, error=error, ts=t0)
    return history.id_of(uid), {"seconds": round(took, 2), "timed_out": timed_out}

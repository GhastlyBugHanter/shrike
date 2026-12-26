"""Raw send: writes the request bytes exactly as given (Content-Length / Transfer-Encoding untouched).

For request-smuggling DETECTION only (timing probes on your own connection). Same scope gate, pacing,
program marker header and shared history as the normal repeater. Nothing is normalised except line
endings (a lone \\n becomes \\r\\n) and the marker header, which is added if missing.
"""
import re
import socket
import ssl
import time
import uuid

from .. import net
from ..proxy.history import MAX_BODY
from ..scope.gate import marker_header
from .sender import Blocked, parse_target, ready

MAX_WAIT = 30


def _crlf(raw):
    return re.sub(r"(?<!\r)\n", "\r\n", raw)


def build(raw, gate, default_marker=""):
    """Returns (method, path, host_header, head_lines, body_bytes, wire_bytes). Raises ValueError."""
    text = _crlf(raw.lstrip("\r\n"))
    head, sep, body = text.partition("\r\n\r\n")
    if not sep:
        raise ValueError("Raw send needs a blank line after the headers.")
    lines = head.split("\r\n")
    m = re.match(r"^(\S+)\s+(\S+)\s+HTTP/1\.[01]$", lines[0].strip())
    if not m:
        raise ValueError("First line must look like: POST /path HTTP/1.1")
    hosts = [ln.split(":", 1)[1].strip() for ln in lines[1:] if ln.lower().startswith("host:")]
    if not hosts:
        raise ValueError("Raw send needs a Host header.")
    marker = gate.marker or default_marker
    mh = marker_header(marker)
    if mh and not any(ln.lower().startswith(mh[0].lower() + ":") for ln in lines[1:]):
        lines.insert(1, "%s: %s" % mh)
    if marker and not mh and not any(ln.lower().startswith("user-agent:") and marker in ln for ln in lines[1:]):
        at = next((i for i, ln in enumerate(lines) if i and ln.lower().startswith("user-agent:")), 0)
        if at:
            lines[at] = lines[at].rstrip() + " " + marker
        else:
            lines.insert(1, "User-Agent: " + marker)
    wire = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body.encode("latin-1")
    return m.group(1).upper(), m.group(2), hosts[0], lines, body.encode("latin-1"), wire


def send_raw(target, raw, gate, history, default_marker="", wait=10, tool="rawsend"):
    """Returns (flow_id, info). info has seconds, timed_out, bytes_in."""
    scheme, host, port = parse_target(target)
    method, path, host_hdr, lines, body_bytes, wire = build(raw, gate, default_marker)
    ok, why = gate.permit_tool(host, path)
    if not ok:
        raise Blocked(why)
    if host_hdr.split(":")[0].lower() != host:
        ok2, why2 = gate.permit_tool(host_hdr.split(":")[0].lower(), path)
        if not ok2:
            raise Blocked("Host header: " + why2)
    named = gate.aims_at_excluded(host, wire.decode("latin-1"))
    if named:
        raise Blocked("The request points to %s, which is on the list of exceptions that must never be touched." % named)
    wait = max(1, min(int(wait or 10), MAX_WAIT))
    uid, t0 = "raw-" + uuid.uuid4().hex, time.time()
    data, error, timed_out, sock = b"", "", False, None
    try:
        def connect():
            s = net.check(socket.create_connection((host, port), timeout=wait))
            if scheme == "https":
                ctx = ssl.create_default_context()
                ctx.set_alpn_protocols(["http/1.1"])
                s = ctx.wrap_socket(s, server_hostname=host)
            return s
        sock = ready(gate, host, connect, lambda s: s.close())
        sock.settimeout(wait)
        t0 = time.time()
        sock.sendall(wire)
        gate.sent(host)
        end = time.time() + wait
        while time.time() < end and len(data) <= MAX_BODY:
            try:
                part = sock.recv(65536)
            except socket.timeout:
                timed_out = True
                break
            if not part:
                break
            data += part
        else:
            if time.time() >= end:
                timed_out = True
    except Blocked:
        raise
    except Exception as e:
        error = "%s: %s" % (type(e).__name__, e)
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    took = time.time() - t0
    status, resp_headers, resp_body = None, [], data
    head, sep, rest = data.partition(b"\r\n\r\n")
    m = re.match(rb"^HTTP/1\.[01] (\d{3})", head)
    if m and sep:
        status = int(m.group(1))
        for ln in head.split(b"\r\n")[1:]:
            if b":" in ln:
                k, v = ln.split(b":", 1)
                resp_headers.append((k.decode("latin-1").strip(), v.decode("latin-1").strip()))
        resp_body = rest
    if timed_out:
        error = (error + " " if error else "") + "read timed out after %.1fs (%d bytes)" % (took, len(data))
    req_headers = [tuple(x.strip() for x in ln.split(":", 1)) for ln in lines[1:] if ":" in ln]
    history.save(uid, tool, method, scheme, host, port, path, "HTTP/1.1", req_headers, body_bytes,
                 status=status, resp_headers=resp_headers, resp_body=resp_body, duration=took, error=error, ts=t0)
    return history.id_of(uid), {"seconds": round(took, 2), "timed_out": timed_out, "bytes_in": len(data)}

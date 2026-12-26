"""Sends one hand-edited request. Every send passes the scope gate and lands in the shared history."""
import http.client
import re
import ssl
import time
import urllib.parse
import uuid

from .. import net
from ..proxy.history import MAX_BODY
from ..proxy.scrub import MASKS
from ..scope.gate import Blocked, marker_header   # noqa: F401  (Blocked is imported from here)
from . import body as bodies

TIMEOUT = 30


def parse_target(target):
    u = urllib.parse.urlsplit(target.strip() if "://" in target else "https://" + target.strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("The target must look like https://host or https://host:port.")
    return u.scheme, u.hostname.lower(), u.port or (443 if u.scheme == "https" else 80)


def parse_raw(raw):
    text = raw.lstrip("\r\n")
    cut = re.search(r"\r?\n\r?\n", text)                   # the body keeps its line ends exactly as they were given
    head, body = (text[:cut.start()], text[cut.end():]) if cut else (text, "")
    lines = head.replace("\r\n", "\n").split("\n")
    m = re.match(r"^(\S+)\s+(\S+)(?:\s+HTTP/[\d.]+)?\s*$", lines[0].strip())
    if not m:
        raise ValueError("The first line must look like: GET /path HTTP/1.1")
    headers = []
    for ln in lines[1:]:
        if not ln.strip():
            continue
        if ":" not in ln:
            raise ValueError("This header line has no colon: " + ln[:80])
        k, v = ln.split(":", 1)
        headers.append((k.strip(), v.strip()))
    return m.group(1).upper(), m.group(2), headers, body


def raw_from_flow(f, original=None):
    """Builds editable request text from a stored exchange. original: its body bytes (history.req_bytes), so that
    uploads and binary content can be sent again unchanged."""
    headers = [(k, v) for k, v in f["req_headers"] if not k.startswith(":") and k.lower() != "content-length"]
    if original is None or original[0][:2] != b"\x1f\x8b":        # the history keeps bodies unpacked, so they go out unpacked
        headers = [(k, v) for k, v in headers if k.lower() != "content-encoding"]
    if not any(k.lower() == "host" for k, _ in headers):
        default = (f["scheme"] == "https" and f["port"] == 443) or (f["scheme"] == "http" and f["port"] == 80)
        headers.insert(0, ("Host", f["host"] if default else "%s:%d" % (f["host"], f["port"])))
    if original is not None:
        body = bodies.to_text(original[0], bodies.content_type(headers))
    else:
        body = f["req_body"]["text"] if not f["req_body"]["binary"] else ""
    version = "HTTP/2" if str(f.get("http_version") or "").startswith("HTTP/2") and f["scheme"] == "https" else "HTTP/1.1"
    return "%s %s %s\n%s\n\n%s" % (f["method"], f["path"], version, "\n".join("%s: %s" % h for h in headers), body)


def _connect(scheme, host, port):
    if scheme == "https":
        return http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=ssl.create_default_context())
    return http.client.HTTPConnection(host, port, timeout=TIMEOUT)


def _decode(body, encoding):
    return net.unpack(body, encoding)


def other_host(target, raw):
    """The host the request names when that is another than the one it is sent to, or ''."""
    host = parse_target(target)[1]
    _, path, headers, _ = parse_raw(raw)
    names = [v for k, v in headers if k.lower() in ("host", ":authority")]
    if re.match(r"(?i)https?://", path):
        names.append(urllib.parse.urlsplit(path).netloc)
    for v in names:
        name = re.sub(r":\d*$", "", v.strip().lower().rsplit("@", 1)[-1]).strip(".")
        if name != host:
            return v.strip() or "(empty)"
    return ""


STALE = 4.0          # seconds a connection may wait for its turn before it is opened again


def ready(gate, host, connect, close, count=1):
    """An open connection whose turn has come. It is opened before the wait, so a slow connection does not move the request
    into the same second as the next one. Opening it sends no request."""
    c, t = connect(), time.time()
    try:
        gate.wait(host, count)
    except BaseException:
        close(c)
        raise
    if time.time() - t > STALE:            # servers close connections that stay silent
        close(c)
        c = connect()
    return c


def prepare(target, raw, gate, default_marker="", original=None):
    """Everything a send needs, after the scope check. Raises Blocked or ValueError before anything is sent."""
    scheme, host, port = parse_target(target)
    method, path, headers, body = parse_raw(raw)
    ok, why = gate.permit_tool(host, path)
    if not ok:
        raise Blocked(why)
    named = gate.aims_at_excluded(host, re.split(r"\r?\n\r?\n", raw.lstrip("\r\n"), maxsplit=1)[0])
    if named:
        raise Blocked("The request points to %s, which is on the list of exceptions that must never be touched." % named)
    masked = next((x for x in MASKS if x in raw or urllib.parse.quote(x) in raw), "")
    if masked:
        raise ValueError("The request contains %s: the value was masked when it was saved. Type in the real value first, "
                         "otherwise you try the target with the wrong password." % masked)
    body_bytes = bodies.to_bytes(body, bodies.content_type(headers), *(original or (b"", None)))
    marker = gate.marker or default_marker
    header = marker_header(marker)        # 'X-Name: value' markers go out as a header of their own
    if header:
        marker = ""
    out, has_host = [], False
    for k, v in headers:
        low = k.lower()
        if low in ("content-length", "transfer-encoding"):
            continue                      # the length is always set from the real body
        if header and low == header[0].lower():
            continue                      # always the program's own value, put back below
        if low == "accept-encoding":
            v = "gzip, deflate"           # encodings the repeater can unpack for reading
        if low == "host":
            has_host = True
        if low == "user-agent" and marker and marker not in v:
            v = (v + " " + marker).strip()
        out.append((k, v))
    if not has_host:
        out.insert(0, ("Host", host if port in (80, 443) else "%s:%d" % (host, port)))
    if marker and not any(k.lower() == "user-agent" for k, _ in out):
        out.append(("User-Agent", marker))
    if header:
        out.append(header)
    if body_bytes or method in ("POST", "PUT", "PATCH"):
        out.append(("Content-Length", str(len(body_bytes))))
    return scheme, host, port, method, path, out, body_bytes



STREAM_SECONDS = 8   # a server-sent event stream never ends: keep what arrives in this many seconds


def _read_stream(conn, resp):
    """Reads an endless text/event-stream for STREAM_SECONDS and returns what came, instead of timing out empty."""
    import socket
    end, chunks, size = time.time() + STREAM_SECONDS, [], 0
    try:
        conn.sock.settimeout(1)
    except Exception:
        pass
    while time.time() < end and size <= MAX_BODY:
        try:
            part = resp.read1(65536)
        except socket.timeout:
            continue
        except Exception:
            break
        if not part:
            break
        chunks.append(part)
        size += len(part)
    return b"".join(chunks)

def send(target, raw, gate, history, default_marker="", tool="repeater", original=None, who=None):
    """Returns the id of the stored exchange. Raises Blocked or ValueError before anything is sent."""
    scheme, host, port, method, path, out, body_bytes = prepare(target, raw, gate, default_marker, original)
    from . import h2send
    if h2send.wants_h2(raw):
        uid, t0, left = "rep-" + uuid.uuid4().hex, time.time(), []
        try:
            status, resp_headers, resp_body, error, took = h2send.send_many(scheme, host, port, method, path, out, body_bytes, 1, gate, left)[0]
        except Blocked:
            raise
        except h2send.NoH2 as e:
            raise ValueError(str(e))
        except Exception as e:
            status, resp_headers, resp_body, error, took = None, None, b"", "%s: %s" % (type(e).__name__, e), time.time() - t0
        history.save(uid, tool, method, scheme, host, port, path, "HTTP/2", out, body_bytes, status=status,
                     resp_headers=resp_headers, resp_body=resp_body, duration=took, error=error, ts=left[0] if left else t0, who=who)
        return history.id_of(uid)
    uid, t0 = "rep-" + uuid.uuid4().hex, time.time()
    status = resp_headers = None
    resp_body, error, conn, left = b"", "", None, t0
    try:
        def connect():
            c = _connect(scheme, host, port)
            c.connect()
            net.check(c.sock)
            return c
        conn = ready(gate, host, connect, lambda c: c.close())
        t0 = time.time()
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for k, v in out:
            conn.putheader(k, v)
        conn.endheaders(body_bytes or None)
        left = time.time()
        gate.sent(host)
        resp = conn.getresponse()
        status, resp_headers = resp.status, resp.getheaders()
        if "event-stream" in (resp.getheader("Content-Type") or "").lower():
            data = _read_stream(conn, resp)
        else:
            data = resp.read(MAX_BODY + 1)
        resp_body = _decode(data, resp.getheader("Content-Encoding")) if len(data) <= MAX_BODY else data
    except Blocked:                                     # paused, or another program, while it waited: nothing was sent
        raise
    except (ValueError, http.client.InvalidURL) as e:   # malformed method, path or header: nothing was sent
        raise ValueError("The request cannot be sent as it is written. Percent-encode special characters in the path "
                         "(e.g. %%C3%%A9 for é). Detail: %s" % e)
    except Exception as e:
        error = "%s: %s" % (type(e).__name__, e)
    finally:
        if conn is not None:
            conn.close()
    history.save(uid, tool, method, scheme, host, port, path, "HTTP/1.1", out, body_bytes, status=status,
                 resp_headers=resp_headers, resp_body=resp_body, duration=time.time() - t0, error=error, ts=left, who=who)      # when it really left: the pace check reads this
    return history.id_of(uid)

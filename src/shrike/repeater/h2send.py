"""HTTP/2 for Repeater and the parallel send, using the h2 library that comes with mitmproxy.

A single send is plain HTTP/2. A parallel send is the single-packet attack: every request goes out on the same
connection without its last frame, and then all the last frames are written in one socket call, so they leave
in one TCP packet and reach the server at the same moment, independent of network jitter. A request is
chosen to go as HTTP/2 when its first line ends in HTTP/2 (e.g. "GET /x HTTP/2")."""
import re
import socket
import ssl
import time

from .. import net
from ..proxy.history import MAX_BODY
from .sender import TIMEOUT, _decode, ready

SKIP = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "host", "te"}


class NoH2(Exception):
    """The server does not speak HTTP/2 (ALPN chose something else)."""


def wants_h2(raw):
    first = raw.replace("\r\n", "\n").lstrip("\n").split("\n", 1)[0].strip()
    return bool(re.search(r"\sHTTP/2(\.0)?$", first, re.I))


def _context():
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    return ctx


def _connect(scheme, host, port):
    import h2.config
    import h2.connection
    if scheme != "https":
        raise NoH2("HTTP/2 needs https here (unencrypted h2c is not supported).")
    sock = net.check(socket.create_connection((host, port), timeout=TIMEOUT))
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock = _context().wrap_socket(sock, server_hostname=host)
    if sock.selected_alpn_protocol() != "h2":
        sock.close()
        raise NoH2("%s does not answer with HTTP/2. Send as HTTP/1.1 instead (change the first line)." % host)
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True, header_encoding=None,
                                                                         validate_outbound_headers=False,
                                                                         normalize_outbound_headers=False,
                                                                         validate_inbound_headers=False))
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())
    import h2.events
    got, end = False, time.time() + 3
    while not got and time.time() < end:          # wait for the server's SETTINGS (its stream limit)
        sock.settimeout(max(0.05, end - time.time()))
        try:
            data = sock.recv(65536)
        except socket.timeout:
            break
        if not data:
            break
        got = any(isinstance(ev, h2.events.RemoteSettingsChanged) for ev in conn.receive_data(data))
        out = conn.data_to_send()
        if out:
            sock.sendall(out)
    return sock, conn


def _headers(method, path, host, port, headers):
    authority = host if port == 443 else "%s:%d" % (host, port)
    for k, v in headers:
        if k.lower() == "host":
            authority = v
    out = [(b":method", method.encode()), (b":authority", authority.encode("latin-1")), (b":scheme", b"https"),
           (b":path", path.encode("latin-1"))]
    out += [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers if k.lower() not in SKIP]
    return out


def _pump(sock, conn, streams, until, limit=TIMEOUT):
    """Reads frames into streams{id: {...}} until until() is true or the time limit passes."""
    import h2.events
    end = time.time() + limit
    while not until() and time.time() < end:
        sock.settimeout(max(0.05, min(1.0, end - time.time())))
        try:
            data = sock.recv(65536)
        except socket.timeout:
            continue
        if not data:
            break
        for ev in conn.receive_data(data):
            s = streams.get(getattr(ev, "stream_id", None))
            if isinstance(ev, h2.events.ResponseReceived) and s is not None:
                s["headers"] = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in ev.headers]
                s["t_first"] = time.time()
            elif isinstance(ev, h2.events.DataReceived):
                if s is not None and len(s["body"]) <= MAX_BODY:
                    s["body"] += ev.data
                conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
            elif isinstance(ev, h2.events.StreamEnded) and s is not None:
                s["done"], s["t_end"] = True, time.time()
            elif isinstance(ev, h2.events.StreamReset) and s is not None:
                s["done"], s["error"], s["t_end"] = True, "The server reset the stream (code %s)" % ev.error_code, time.time()
            elif isinstance(ev, h2.events.ConnectionTerminated):
                for x in streams.values():
                    if not x["done"]:
                        x["done"], x["error"] = True, "The server closed the connection (code %s)" % ev.error_code
        out = conn.data_to_send()
        if out:
            sock.sendall(out)


def _result(s, t0):
    status, headers = None, s.get("headers")
    if headers:
        status = int(dict(headers).get(":status", "0") or 0)
        headers = [(k, v) for k, v in headers if not k.startswith(":")]
    body = s["body"]
    enc = dict((k.lower(), v) for k, v in headers or []).get("content-encoding")
    body = _decode(body, enc) if len(body) <= MAX_BODY else body
    err = s.get("error") or ("" if s.get("done") else "No complete response within the time limit")
    return status, headers, body, err, (s.get("t_end") or time.time()) - t0


def send_many(scheme, host, port, method, path, headers, body, count, gate=None, left=None):
    """count=1: a normal request. count>1: single-packet attack. Returns [(status, headers, body, error, seconds)].
    gate: waits for its turn once the connection is open. left: gets the time when the requests left."""
    connect = lambda: _connect(scheme, host, port)
    sock, conn = ready(gate, host, connect, lambda c: c[0].close(), count) if gate else connect()
    try:
        allowed = conn.remote_settings.max_concurrent_streams or 100
        if count > allowed:
            raise NoH2("The server only allows %d streams at the same time." % allowed)
        if len(body) > 60000:
            raise NoH2("The body is too large to send over HTTP/2 here (at most 60 kB).")
        hdrs = _headers(method, path, host, port, headers)
        streams, order = {}, []
        for _ in range(count):
            sid = conn.get_next_available_stream_id()
            streams[sid] = {"body": b"", "done": False}
            order.append(sid)
            conn.send_headers(sid, hdrs, end_stream=False)
            if len(body) > 1:
                conn.send_data(sid, body[:-1], end_stream=False)
        sock.sendall(conn.data_to_send())          # everything except each request's last frame
        if count > 1:
            time.sleep(0.05)                        # let the server read the openings first
        for sid in order:                           # the last frames, gathered into one write
            conn.send_data(sid, body[-1:] if body else b"", end_stream=True)
        t0 = time.time()
        sock.sendall(conn.data_to_send())
        if left is not None:
            left.append(t0)
        if gate:
            gate.sent(host, count)
        _pump(sock, conn, streams, until=lambda: all(s["done"] for s in streams.values()))
        return [_result(streams[sid], t0) for sid in order]
    finally:
        try:
            conn.close_connection()
            sock.sendall(conn.data_to_send())
        except Exception:
            pass
        sock.close()

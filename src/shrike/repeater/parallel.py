"""Parallel send for race tests: the same request N times, released at the same moment.

Every connection is opened first, each request is written except its last byte, then all last bytes are sent
together (last-byte sync over HTTP/1.1). The burst is never larger than the program's requests-per-second
limit, and afterwards Shrike waits as if the requests had been sent one by one, so the average pace still
holds. Every response lands in the history like any other send."""
import http.client
import socket
import ssl
import threading
import time
import uuid

from .. import net
from ..proxy.history import MAX_BODY
from .sender import TIMEOUT, Blocked, _decode, prepare, ready

MAX_BURST = 20


def limit(gate):
    """Largest burst the active program's pace allows, at most 20. 1 = the program allows no parallel send."""
    try:
        rate = float(gate.d["rate"])
    except (KeyError, TypeError, ValueError):
        rate = 1.0
    return max(1, min(MAX_BURST, int(rate)))


def _open(scheme, host, port):
    sock = net.check(socket.create_connection((host, port), timeout=TIMEOUT))
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["http/1.1"])
        sock = ctx.wrap_socket(sock, server_hostname=host)
    return sock


def burst(target, raw, gate, history, default_marker="", count=2, tool="parallel", original=None, who=None):
    """Returns (flow ids in send order, the group id). Raises Blocked or ValueError before anything is sent."""
    scheme, host, port, method, path, headers, body = prepare(target, raw, gate, default_marker, original)
    allowed = limit(gate)
    count = int(count)
    if count < 2:
        raise ValueError("Enter at least 2 requests.")
    if count > allowed:
        raise Blocked("The program limit is %s requests per second, so at most %d at a time." % (gate.d["rate"], allowed))
    from . import h2send
    if h2send.wants_h2(raw):                         # single-packet attack over one HTTP/2 connection
        group, t0, left = uuid.uuid4().hex[:10], time.time(), []
        try:
            results = h2send.send_many(scheme, host, port, method, path, headers, body, count, gate, left)      # books the whole burst, so the average pace holds
        except h2send.NoH2 as e:
            raise ValueError(str(e))
        ids = []
        for i, (status, resp_headers, resp_body, error, took) in enumerate(results):
            uid = "par-%s-%d" % (group, i + 1)
            history.save(uid, tool + "-h2", method, scheme, host, port, path, "HTTP/2", headers, body, status=status,
                         resp_headers=resp_headers, resp_body=resp_body, duration=took, error=error, ts=left[0] if left else t0, who=who)
            ids.append(history.id_of(uid))
        return ids, group
    if not any(k.lower() == "connection" for k, _ in headers):
        headers = headers + [("Connection", "close")]
    head = "%s %s HTTP/1.1\r\n%s\r\n\r\n" % (method, path, "\r\n".join("%s: %s" % h for h in headers))
    data = head.encode("latin-1", "replace") + body
    group, errors = uuid.uuid4().hex[:10], [""] * count

    def connect():                                   # connecting sends no request
        got = [None] * count
        for i in range(count):
            try:
                got[i], errors[i] = _open(scheme, host, port), ""
            except Exception as e:
                errors[i] = "%s: %s" % (type(e).__name__, e)
        return got
    socks = ready(gate, host, connect, lambda got: [s.close() for s in got if s], count)      # starts when the pace allows, and books the whole burst
    for i, s in enumerate(socks):
        if s is not None:
            try:
                s.sendall(data[:-1])
            except Exception as e:
                errors[i], socks[i] = "%s: %s" % (type(e).__name__, e), None

    gate_open = threading.Barrier(sum(1 for s in socks if s is not None) or 1)
    results = [None] * count

    def finish(i):
        s, t0 = socks[i], None
        status = resp_headers = None
        resp_body, error = b"", errors[i]
        if s is not None:
            try:
                gate_open.wait(10)
                t0 = time.time()
                s.sendall(data[-1:])
                resp = http.client.HTTPResponse(s, method=method)
                resp.begin()
                status, resp_headers = resp.status, resp.getheaders()
                got = resp.read(MAX_BODY + 1)
                resp_body = _decode(got, resp.getheader("Content-Encoding")) if len(got) <= MAX_BODY else got
            except Exception as e:
                error = "%s: %s" % (type(e).__name__, e)
            finally:
                try:
                    s.close()
                except Exception:
                    pass
        results[i] = (t0 or time.time(), time.time(), status, resp_headers, resp_body, error)

    threads = [threading.Thread(target=finish, args=(i,)) for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(TIMEOUT + 15)
    gate.sent(host, count)

    ids = []
    for i, r in enumerate(results):
        t0, t1, status, resp_headers, resp_body, error = r or (time.time(), time.time(), None, None, b"", "no thread")
        uid = "par-%s-%d" % (group, i + 1)
        history.save(uid, tool, method, scheme, host, port, path, "HTTP/1.1", headers, body, status=status,
                     resp_headers=resp_headers, resp_body=resp_body, duration=t1 - t0,
                     error=error, ts=t0, who=who)
        ids.append(history.id_of(uid))
    return ids, group

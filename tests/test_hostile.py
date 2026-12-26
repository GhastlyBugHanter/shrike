"""Shrike as the target: a hostile site, a steered assistant and a stranger."""
import gzip
import http.client
import http.server
import os
import tempfile
import threading
import time
import unittest
import zlib

import _setup  # noqa: F401
from shrike import net
from shrike.proxy.history import History
from shrike.repeater import parallel, rawsend, sender, ws
from shrike.scope.gate import Gate
from shrike.workspace.masking import Masker

KEY = "Zx9Qw7Er5Ty3Ui1Op8As6Df4Gh2Jk0Lz"


class Peer:
    def __init__(self, ip, port=443):
        self.at, self.closed = (ip, port), False

    def getpeername(self):
        return self.at

    def close(self):
        self.closed = True


class Addresses(unittest.TestCase):
    def tearDown(self):
        net.ALLOW_LOCAL[0] = True

    def test_private_addresses(self):
        net.ALLOW_LOCAL[0] = False
        for ip in ("127.0.0.1", "192.168.1.1", "10.0.0.5", "169.254.169.254", "::1", "::ffff:127.0.0.1", "fe80::1%3", "0.0.0.0", "100.64.0.1"):
            p = Peer(ip)
            with self.assertRaises(PermissionError, msg=ip): net.check(p)
            self.assertTrue(p.closed)
        for ip in ("8.8.8.8", "2606:4700::1111"):
            net.check(Peer(ip))

    def test_shrike_itself_is_never_a_target(self):
        for port in (9777, 9778, 9787, 9898, 9899, 19800):              # also when a lab of your own is allowed
            with self.assertRaisesRegex(PermissionError, "Shrike itself"): net.check(Peer("127.0.0.1", port))
        net.check(Peer("127.0.0.1", 8080))

    def test_every_way_of_sending_checks_it(self):
        hits = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path); self.send_response(200); self.end_headers()

            def log_message(self, *a): pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close); self.addCleanup(srv.shutdown)
        real = __import__("socket").getaddrinfo
        import socket
        socket.getaddrinfo = lambda host, *a, **k: real("127.0.0.1" if host == "rebind.o.com" else host, *a, **k)
        self.addCleanup(setattr, socket, "getaddrinfo", real)
        gate = Gate(os.path.join(tempfile.mkdtemp(), "s.json")); gate.activate("p", "o", "O", "u", [("*.o.com", "web")])
        gate.update({"rules_read": True, "rate": 50, "paused": False}); h = History(":memory:")
        target, raw = "http://rebind.o.com:%d" % srv.server_address[1], "GET /x HTTP/1.1\nHost: rebind.o.com\n\n"
        sender.send(target, raw, gate, h); self.assertEqual(len(hits), 1)               # the road is open when a lab is allowed
        net.ALLOW_LOCAL[0] = False
        self.assertIn("private network", h.get(sender.send(target, raw, gate, h))["error"])
        parallel.burst(target, raw, gate, h, count=2)
        rawsend.send_raw(target, raw, gate, h, wait=1)
        with self.assertRaises(PermissionError): ws.connect(target.replace("http", "ws") + "/", "", gate, h)
        self.assertEqual(len(hits), 1)


class Scope(unittest.TestCase):
    def setUp(self):
        self.g = Gate(os.path.join(tempfile.mkdtemp(), "s.json"))
        self.g.activate("p", "x", "X", "u", [("*.x.com", "web"), ("https://y.com/docs", "web"), ("*.com", "web"), ("*.co.uk", "web")])
        self.g.update({"rules_read": True, "paused": False, "exclude": ["a.x.com/pay"]})

    def test_a_forbidden_path_written_another_way(self):
        for p in ("/pay", "/pay/1?x", "//pay", "/x/../pay", "/%70ay", "/%2570ay", "/PAY", "/./pay", "/x/..;/pay", "/x\\\\..\\\\pay", "/pay;a=1", "http://a.x.com/pay", "/x/%2e%2e/pay"):
            self.assertFalse(self.g.permit_tool("a.x.com", p)[0], p); self.assertTrue(self.g.browser_block("a.x.com", p), p)
        for p in ("/", "/payments", "/a/pay", "/?next=/pay"):
            self.assertTrue(self.g.permit_tool("a.x.com", p)[0], p); self.assertFalse(self.g.browser_block("a.x.com", p), p)

    def test_a_path_limit_cannot_be_climbed_out_of(self):
        for p in ("/docs/../admin", "/docs/%2e%2e/admin", "/docs/..;/admin", "/docs/%252e%252e/admin", "/docsx"):
            self.assertFalse(self.g.permit_tool("y.com", p)[0], p)
        for p in ("/docs", "/docs/a%20b/c?d=../..", "/docs/a/../b"):
            self.assertTrue(self.g.permit_tool("y.com", p)[0], p)

    def test_a_whole_ending_is_not_a_scope(self):
        for host in ("victim.com", "shop.co.uk", "a.x.com\n"):
            self.assertFalse(self.g.in_scope(host), host)
        self.assertTrue(self.g.in_scope("a.x.com")); self.assertIn("everybody", self.g.view()["rows"][2]["means"])


class Bombs(unittest.TestCase):
    def test_unpacking_stops(self):
        c = zlib.compressobj(9, zlib.DEFLATED, 31); bomb = b"".join(c.compress(bytes(10_000_000)) for _ in range(20)) + c.flush()
        t = time.time(); self.assertEqual(len(net.unpack(bomb, "gzip", 1_000_000)), 1_000_000); self.assertLess(time.time() - t, 2)
        import brotli
        self.assertEqual(len(net.unpack(brotli.compress(bytes(100_000_000)), "br", 1_000_000)), 1_000_000)

    def test_normal_bodies(self):
        import brotli
        text = b"hello " * 1000; raw = zlib.compressobj(9, zlib.DEFLATED, -15)
        for enc, data in (("gzip", gzip.compress(text)), ("GZIP", gzip.compress(text[:3000]) + gzip.compress(text[3000:])), ("deflate", zlib.compress(text)),
                          ("deflate", raw.compress(text) + raw.flush()), ("br", brotli.compress(text)), ("", text), ("gzip", text), ("odd", text)):
            self.assertEqual(net.unpack(data, enc), text, enc)


class Flood(unittest.TestCase):
    def test_a_page_cannot_fill_the_disk(self):
        from shrike.proxy.domwatch import DomLog
        d = DomLog(History(":memory:").db)
        for i in range(30):
            d.add({"page": "p", "origin": "o", "events": [{"k": "listener", "src": "f%d-%d" % (i, j)} for j in range(200)]})
        self.assertLessEqual(d.db.execute("SELECT COUNT(*) FROM dom_listeners").fetchone()[0], 5000)


class Hidden(unittest.TestCase):
    def test_shapes_that_hid_a_secret(self):
        for s in ("next=%2Fcb%3Faccess_token%3D" + KEY, "next=%252Fcb%253Faccess_token%253D" + KEY, "a: 1\naccess_token: " + KEY, "- password: " + KEY,
                  '{"name":"access_token","value":"%s"}' % KEY, '{"value":"%s","name":"access_token"}' % KEY, '{"access\\u005ftoken":"%s"}' % KEY,
                  '{\\"name\\":\\"access_token\\",\\"value\\":\\"%s\\"}' % KEY):
            self.assertNotIn(KEY, Masker().clean(s), s)
        for card in ("4242424242424242", "4242 4242 4242 4242", "5555-5555-5555-4444", "378282246310005"):
            self.assertNotIn(card, Masker().clean('{"number":"%s"}' % card))

    def test_ordinary_text_is_left_alone(self):
        for s in ("id: 4242424242424241", '{"name":"city","value":"Stockholm"}', "title: Welcome", "Session: expired on Monday", "order 6011000990139425000", "next=%2Fhome%3Fpage%3D2"):
            self.assertEqual(Masker().clean(s), s)


if __name__ == "__main__":
    unittest.main()

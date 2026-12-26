import gzip, http.client, http.server, json, os, sys, threading, unittest
import _setup  # noqa: F401
from shrike.proxy.history import History
from shrike.repeater import sender
from shrike.repeater.store import Repeater
from shrike.scope.gate import Gate

SEEN = []


class Target(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self): self.do_GET()
    def do_GET(self):
        n = int(self.headers.get("Content-Length") or 0)
        SEEN.append({"line": self.requestline, "headers": dict(self.headers), "body": self.rfile.read(n)})
        body = json.dumps({"path": self.path, "who": self.headers.get("Cookie", "")}).encode()
        if "gzip" in self.path:
            body = gzip.compress(body)
        self.send_response(403 if "deny" in self.path else 200)
        self.send_header("Content-Type", "application/json")
        if "gzip" in self.path: self.send_header("Content-Encoding", "gzip")
        self.send_header("Set-Cookie", "a=1"); self.send_header("Set-Cookie", "b=2")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)


class RepeaterTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        port = cls.srv.server_address[1]
        sender._connect = lambda scheme, host, p: http.client.HTTPConnection("127.0.0.1", port, timeout=5)

    @classmethod
    def tearDownClass(cls): cls.srv.shutdown()

    def setUp(self):
        SEEN.clear()
        self.h = History(":memory:"); self.rep = Repeater(self.h); self.g = Gate()
        self.g.activate("p", "x", "X", "u", [("api.x.com", "web")]); self.g.update({"rules_read": True, "marker": "bb-me", "rate": 50})

    def test_parse(self):
        self.assertEqual(sender.parse_target("api.x.com"), ("https", "api.x.com", 443))
        self.assertEqual(sender.parse_target("http://Api.X.com:8080/ignored"), ("http", "api.x.com", 8080))
        for bad in ("ftp://x.com", "https://"):
            with self.assertRaises(ValueError): sender.parse_target(bad)
        self.assertEqual(sender.parse_raw("post /a?b=1 HTTP/2\r\nA: 1\r\nB:  x:y \r\n\r\nline1\n\nline3"),
                         ("POST", "/a?b=1", [("A", "1"), ("B", "x:y")], "line1\n\nline3"))
        for bad in ("", "GET", "GET / HTTP/1.1\nno colon here"):
            with self.assertRaises(ValueError): sender.parse_raw(bad)

    def test_send_records_and_fixes_headers(self):
        raw = "POST /v2/items?x=1 HTTP/1.1\nUser-Agent: Chrome\nContent-Length: 999\nAccept-Encoding: br, zstd\nCookie: s=A\n\n{\"n\":1}"
        fid = sender.send("https://api.x.com", raw, self.g, self.h)
        got = SEEN[0]
        self.assertEqual(got["line"], "POST /v2/items?x=1 HTTP/1.1")
        self.assertEqual(got["body"], b'{"n":1}')
        self.assertEqual(got["headers"]["Content-Length"], "7")            # recomputed from the real body
        self.assertEqual(got["headers"]["Host"], "api.x.com")              # added when missing
        self.assertEqual(got["headers"]["User-Agent"], "Chrome bb-me")     # the program's marker is enforced
        self.assertEqual(got["headers"]["Accept-Encoding"], "gzip, deflate")
        f = self.h.get(fid)
        self.assertEqual((f["tool"], f["status"], f["host"], f["method"]), ("repeater", 200, "api.x.com", "POST"))
        self.assertEqual(json.loads(f["resp_body"]["text"])["who"], "s=A")
        self.assertEqual([v for k, v in f["resp_headers"] if k == "Set-Cookie"], ["a=1", "b=2"])

    def test_gzip_is_unpacked(self):
        f = self.h.get(sender.send("api.x.com", "GET /gzip HTTP/1.1\n\n", self.g, self.h))
        self.assertEqual(json.loads(f["resp_body"]["text"])["path"], "/gzip")

    def test_gate_blocks_before_anything_is_sent(self):
        for target, change, word in (("https://evil.org", {}, "out of scope"), ("api.x.com", {"rules_read": False}, "rules"),
                                     ("api.x.com", {"rules_read": True, "paused": True}, "paused")):
            self.g.update(change)
            with self.assertRaises(sender.Blocked) as c: sender.send(target, "GET / HTTP/1.1\n\n", self.g, self.h)
            self.assertIn(word, str(c.exception))
        self.assertEqual((SEEN, self.h.count()), ([], 0))

    def test_bad_request_text_sends_nothing(self):
        with self.assertRaises(ValueError): sender.send("api.x.com", "GET /a b HTTP/1.1\nX: 1\n\n", self.g, self.h)
        with self.assertRaises(ValueError): sender.send("api.x.com", "GET /\x7f HTTP/1.1\n\n", self.g, self.h)
        self.assertEqual(SEEN, [])

    def test_network_error_is_recorded(self):
        old = sender._connect
        sender._connect = lambda *a: http.client.HTTPConnection("127.0.0.1", 9, timeout=1)
        try: f = self.h.get(sender.send("api.x.com", "GET / HTTP/1.1\n\n", self.g, self.h))
        finally: sender._connect = old
        self.assertIsNone(f["status"]); self.assertTrue(f["error"])

    def test_items_sends_and_diff(self):
        self.h.save("u1", "proxy", "GET", "https", "api.x.com", 443, "/v2/files/12?x=1", "HTTP/2.0",
                    [(":authority", "api.x.com"), ("cookie", "s=A"), ("content-length", "0")], b"", status=200, resp_headers=[], resp_body=b"")
        raw = sender.raw_from_flow(self.h.get(1))
        self.assertEqual(raw, "GET /v2/files/12?x=1 HTTP/2\nHost: api.x.com\ncookie: s=A\n\n")   # an HTTP/2 exchange is replayed as HTTP/2
        i = self.rep.create("A", "https://api.x.com", raw)
        a = sender.send("api.x.com", "GET /one HTTP/1.1\nCookie: s=A\n\n", self.g, self.h); self.rep.add_send(i, a)
        b = sender.send("api.x.com", "GET /deny HTTP/1.1\nCookie: s=B\n\n", self.g, self.h); self.rep.add_send(i, b)
        item = self.rep.get(i)
        self.assertEqual(sorted(s["status"] for s in item["sends"]), [200, 403])
        self.assertEqual(self.rep.items()[0]["sends"], 2)
        d = self.rep.diff(a, b)
        self.assertFalse(d["same"])
        self.assertTrue(any(l.startswith("-") and "200" in l for l in d["lines"]) and any(l.startswith("+") and "403" in l for l in d["lines"]))
        self.assertTrue(self.rep.diff(a, a)["same"])
        self.assertIsNone(self.rep.diff(a, 9999))
        self.rep.save(i, "B", "https://api.x.com", "GET / HTTP/1.1\n\n"); self.assertEqual(self.rep.get(i)["name"], "B")
        self.rep.delete(i); self.assertIsNone(self.rep.get(i)); self.assertEqual(self.h.count(), 3)   # history is kept


if __name__ == "__main__":
    unittest.main()

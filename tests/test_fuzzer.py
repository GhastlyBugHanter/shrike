import http.client, http.server, json, os, sys, tempfile, threading, time, unittest
import _setup  # noqa: F401
from shrike.fuzzer import engine
from shrike.proxy.history import History
from shrike.repeater import sender
from shrike.scope.gate import Gate

SEEN = []
MODE = {"v": "normal"}


class Target(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self): self.do_GET()
    def do_GET(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode()
        SEEN.append((self.path, body))
        if MODE["v"] == "429": code, out = 429, "slow down"
        elif self.path.startswith("/items/7"): code, out = 200, "secret item seven " + "x" * 300
        elif self.path.startswith("/items/"): code, out = 404, "nothing"
        else: code, out = 200, "ok"
        raw = out.encode()
        self.send_response(code); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)


class FuzzerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        port = cls.srv.server_address[1]
        cls._old = sender._connect
        sender._connect = lambda s, h, p: http.client.HTTPConnection("127.0.0.1", port, timeout=5)

    @classmethod
    def tearDownClass(cls): sender._connect = cls._old; cls.srv.shutdown()

    def setUp(self):
        SEEN.clear(); MODE["v"] = "normal"
        self.dir = tempfile.TemporaryDirectory(); self.db = os.path.join(self.dir.name, "h.sqlite"); History(self.db).close()
        self.g = Gate(); self.g.activate("p", "x", "X", "u", [("api.x.com", "web")]); self.g.update({"rules_read": True, "rate": 100})

    def tearDown(self): self.dir.cleanup()

    def go(self, raw, source, mode="sniper", **kw):
        engine.start(self.db, self.g, "https://api.x.com", raw, mode, source, **kw)
        for _ in range(400):
            if not engine.JOB["running"]: break
            time.sleep(0.02)
        return engine.JOB["rows"]

    def test_positions_and_build(self):
        fixed, defaults = engine.split("GET /a/§1§?q=§x§ HTTP/1.1\nH: §v§\n\n")
        self.assertEqual(defaults, ["1", "x", "v"])
        self.assertEqual(engine.build(fixed, defaults, defaults), "GET /a/1?q=x HTTP/1.1\nH: v\n\n")          # markers gone, text intact
        self.assertEqual(engine.build(fixed, defaults, ["a b/..", defaults[1], "a b"]), "GET /a/a%20b%2F..?q=x HTTP/1.1\nH: a b\n\n")
        self.assertEqual(engine.build(fixed, defaults, ["a b", defaults[1], defaults[2]], exact=True), "GET /a/a b?q=x HTTP/1.1\nH: v\n\n")
        with self.assertRaises(ValueError): engine.split("GET /§a HTTP/1.1")

    def test_payload_sources(self):
        self.assertEqual(engine.payloads({"kind": "lines", "text": "a\r\n\nb c\n"})[0], ["a", "b c"])
        self.assertEqual(engine.payloads({"kind": "range", "from": 8, "to": 11, "pad": 3})[0], ["008", "009", "010", "011"])
        self.assertEqual(engine.payloads({"kind": "range", "from": 0, "to": 10, "step": 5})[0], ["0", "5", "10"])
        for bad in ({"kind": "range", "from": 5, "to": 1}, {"kind": "range", "from": "x", "to": 1}, {"kind": "lines", "text": ""},
                    {"kind": "range", "from": 0, "to": 10 ** 7}, {"kind": "file", "name": "../../etc/passwd"}, {"kind": "nope"}):
            with self.assertRaises(ValueError): engine.payloads(bad)
        old = engine.WORDLISTS; engine.WORDLISTS = self.dir.name
        try:
            with open(os.path.join(self.dir.name, "w.txt"), "w") as f: f.write("one\ntwo\r\n\nthree\n")
            self.assertEqual(engine.payloads({"kind": "file", "name": "w.txt"})[0], ["one", "two", "three"])
            self.assertEqual(engine.payloads({"kind": "file", "name": "sub/../w.txt"})[0], ["one", "two", "three"])   # only the file name counts
            self.assertIn("w.txt", [w["name"] for w in engine.wordlists()])
        finally: engine.WORDLISTS = old

    def test_plan_modes(self):
        raw = "GET /§a§/§b§ HTTP/1.1\n\n"; src = {"kind": "lines", "text": "1\n2"}
        self.assertEqual(engine.plan(raw, "sniper", src)["jobs"], [(1, "1"), (1, "2"), (2, "1"), (2, "2")])
        self.assertEqual(engine.plan(raw, "all", src)["jobs"], [(0, "1"), (0, "2")])
        with self.assertRaises(ValueError): engine.plan("GET / HTTP/1.1\n\n", "sniper", src)

    def test_run_finds_the_odd_one(self):
        rows = self.go("GET /items/§1§ HTTP/1.1\n\n", {"kind": "range", "from": 5, "to": 9}, grep="secret")
        self.assertEqual(engine.JOB["error"], "")
        self.assertEqual([p for p, _ in SEEN], ["/items/1", "/items/5", "/items/6", "/items/7", "/items/8", "/items/9"])   # original first
        self.assertEqual(rows[0]["payload"], "(original)")
        odd = [r for r in rows if r["differs"]]
        self.assertEqual([(r["payload"], r["status"], r["grep"]) for r in odd], [("7", 200, True)])
        h = History(self.db)
        self.assertTrue(all(f["tool"] == "fuzzer" for f in h.list({}))); self.assertEqual(h.count(), 6); h.close()

    def test_all_positions_and_body(self):
        self.go("POST /x?a=§1§ HTTP/1.1\nContent-Type: application/json\n\n{\"id\": \"§1§\"}", {"kind": "lines", "text": "a b"}, mode="all")
        self.assertEqual(SEEN[1], ("/x?a=a%20b", '{"id": "a b"}'))                # encoded in the address, untouched in the body

    def test_stops_when_target_says_slow_down(self):
        MODE["v"] = "normal"
        engine.SLOW_DOWN_STOP = 3
        def flip():
            time.sleep(0.01); MODE["v"] = "429"
        rows = None
        MODE["v"] = "429"
        rows = self.go("GET /§a§ HTTP/1.1\n\n", {"kind": "range", "from": 1, "to": 50})
        self.assertIn("429", engine.JOB["error"])
        self.assertEqual(len(SEEN), 3)                                             # original + two payloads, then it gave up
        engine.SLOW_DOWN_STOP = 5

    def test_gate(self):
        with self.assertRaises(sender.Blocked): engine.start(self.db, self.g, "https://evil.org", "GET /§a§ HTTP/1.1\n\n", "sniper", {"kind": "lines", "text": "x"})
        self.g.update({"rules_read": False})
        with self.assertRaises(sender.Blocked): engine.start(self.db, self.g, "https://api.x.com", "GET /§a§ HTTP/1.1\n\n", "sniper", {"kind": "lines", "text": "x"})
        self.assertEqual(SEEN, [])

    def test_pause_mid_run_stops_everything(self):
        self.g.update({"rate": 20})
        engine.start(self.db, self.g, "https://api.x.com", "GET /§a§ HTTP/1.1\n\n", "sniper", {"kind": "range", "from": 1, "to": 200})
        time.sleep(0.3); self.g.update({"paused": True})
        for _ in range(100):
            if not engine.JOB["running"]: break
            time.sleep(0.02)
        self.assertFalse(engine.JOB["running"]); self.assertIn("paused", engine.JOB["error"])
        sent = len(SEEN); time.sleep(0.2); self.assertEqual(len(SEEN), sent); self.assertLess(sent, 30)
        self.g.update({"paused": False})

    def test_path_limited_scope_blocks_single_payloads(self):
        g = Gate(); g.activate("p", "x", "X", "u", [("https://api.x.com/items", "web")]); g.update({"rules_read": True, "rate": 100}); self.g = g
        rows = self.go("GET /§items§/7 HTTP/1.1\n\n", {"kind": "lines", "text": "admin\nitems"})
        self.assertIn("That path", rows[1]["note"]); self.assertEqual(rows[2]["status"], 200)
        self.assertEqual([p for p, _ in SEEN], ["/items/7", "/items/7"])           # /admin/7 never left the machine

    def test_too_many_and_stop(self):
        with self.assertRaises(ValueError): engine.start(self.db, self.g, "https://api.x.com", "GET /§a§/§b§ HTTP/1.1\n\n", "sniper", {"kind": "range", "from": 1, "to": 3000})
        self.g.update({"rate": 20})
        engine.start(self.db, self.g, "https://api.x.com", "GET /§a§ HTTP/1.1\n\n", "sniper", {"kind": "range", "from": 1, "to": 500})
        time.sleep(0.25); engine.JOB["stop"] = True
        for _ in range(100):
            if not engine.JOB["running"]: break
            time.sleep(0.02)
        self.assertIn("Stopped after", engine.JOB["note"]); self.assertLess(len(SEEN), 30)


if __name__ == "__main__":
    unittest.main()

import http.client, http.server, json, os, sys, tempfile, threading, time, unittest
import _setup  # noqa: F401
from shrike.ab import runner
from shrike.ab.accounts import Accounts, parse_headers, session_headers, wrong_program
from shrike.proxy.history import History
from shrike.repeater import sender
from shrike.scope.gate import Gate

SEEN = []
PRIVATE = {"/files/12": "A", "/files/77": "B"}          # who owns what


class Target(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_DELETE(self): self.do_GET()
    def do_GET(self):
        who = {"s=A": "A", "s=B": "B", "s=OLD": None}.get(self.headers.get("Cookie", ""), None)
        SEEN.append((self.command, self.path, who, self.headers.get("X-Csrf")))
        path = self.path.split("?")[0]
        if path == "/me": code, body = (200, {"me": who}) if who else (401, {"error": "login"})
        elif path == "/walled":           # as Cloudflare does: a program is stopped, a browser comes through
            if "Chrome" not in self.headers.get("User-Agent", ""):
                self.send_response(403); self.send_header("cf-mitigated", "challenge"); self.send_header("Content-Length", "0"); self.end_headers(); return
            code, body = (200, {"me": who}) if who else (401, {})
        elif path == "/wall-always": code, body = 403, {"x": "<title>Just a moment...</title>"}
        elif path == "/public": code, body = 200, {"news": "hello"}
        elif path == "/leaky/12": code, body = (200, {"id": 12, "name": "PRIV-A-FIL-1.txt", "owner": "A"}) if who else (401, {})
        elif path in PRIVATE: code, body = (200, {"id": path, "name": "PRIV-%s-FIL" % PRIVATE[path]}) if who == PRIVATE[path] else ((403, {"error": "no"}) if who else (401, {}))
        else: code, body = 404, {}
        raw = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw)))
        self.end_headers(); self.wfile.write(raw)


class AbTest(unittest.TestCase):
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
        SEEN.clear()
        self.dir = tempfile.TemporaryDirectory(); self.db = os.path.join(self.dir.name, "h.sqlite")
        self.h = History(self.db); self.acc = Accounts(self.h)
        self.g = Gate(); self.g.activate("p", "x", "X", "u", [("api.x.com", "web")]); self.g.update({"rules_read": True, "rate": 100})
        self.a = self.acc.save(0, "A", [["Cookie", "s=A"], ["X-Csrf", "ta"]], "https://api.x.com/me")
        self.b = self.acc.save(0, "B", [["Cookie", "s=B"], ["X-Csrf", "tb"]], "https://api.x.com/me")
        for a in (self.a, self.b): self.acc.db.execute("UPDATE accounts SET program='p:x' WHERE id=?", (a,))
        self.acc.db.commit()
        for i, (m, p) in enumerate([("GET", "/files/12"), ("GET", "/leaky/12"), ("GET", "/public"), ("DELETE", "/files/12"), ("GET", "/nope")], 1):
            self.h.save("u%d" % i, "proxy", m, "https", "api.x.com", 443, p, "HTTP/1.1", [("cookie", "s=A"), ("x-csrf", "ta"), ("accept", "*/*")], b"",
                        status=200, resp_headers=[("Content-Type", "application/json")], resp_body=b'{"x":1}')

    def tearDown(self): self.h.close(); self.dir.cleanup()

    def go(self, **spec):
        base = {"numbers": [1, 2, 3, 4, 5], "as_id": self.b, "base_id": self.a, "anon": False, "changing": False, "marker": ""}
        base.update(spec)
        runner.start(self.db, self.g, base)
        for _ in range(200):
            if not runner.JOB["running"]: break
            time.sleep(0.05)
        return {r["nr"]: r for r in runner.JOB["rows"]}

    def test_the_login_check_looks_like_the_browser(self):
        self.h.save("b1", "proxy", "GET", "https", "api.x.com", 443, "/page", "HTTP/1.1", [("User-Agent", "Mozilla/5.0 Chrome/999"), ("Accept-Language", "sv"), ("Cookie", "s=A"), ("X-Other", "1"), ("If-None-Match", "e")], b"", status=200)
        self.acc.db.execute("UPDATE accounts SET control='https://api.x.com/walled'"); self.acc.db.commit()
        state = lambda i: runner.login_state(self.acc.get(i), self.g, self.h, "")
        self.assertEqual(state(self.b), (True, "")); f = self.h.get(self.h.db.execute("SELECT MAX(id) FROM flows").fetchone()[0])
        got = {k.lower(): v for k, v in f["req_headers"]}
        self.assertEqual((got["user-agent"], got["accept-language"], got["cookie"]), ("Mozilla/5.0 Chrome/999", "sv", "s=B")); self.assertNotIn("x-other", got); self.assertNotIn("if-none-match", got)
        self.acc.set_headers(self.b, [["Cookie", "s=OLD"]]); self.assertIs(state(self.b)[0], False); self.assertIn("expired", state(self.b)[1])

    def test_a_bot_check_is_not_a_logged_out_account(self):
        self.acc.db.execute("UPDATE accounts SET control='https://api.x.com/wall-always'"); self.acc.db.commit()
        alive, why = runner.login_state(self.acc.get(self.a), self.g, self.h, ""); self.assertIsNone(alive); self.assertIn("bot check", why); self.assertNotIn("expired", why)
        r = self.go(numbers=[1, 2]); self.assertFalse(runner.JOB["error"]); self.assertIn("bot check", runner.JOB["note"]); self.assertEqual((r[1]["verdict"], r[2]["verdict"]), (runner.HELD, runner.HIT))
        self.h.save("w", "proxy", "GET", "https", "api.x.com", 443, "/wall-always", "HTTP/1.1", [], b"", status=200, resp_body=b"{}")
        n = self.h.id_of("w"); r = self.go(numbers=[n]); self.assertEqual(r[n]["verdict"], runner.UNSURE); self.assertIn("bot check", r[n]["why"]); self.assertEqual(runner.JOB["done"], 1)

    def test_helpers(self):
        self.assertEqual(runner.parse_numbers("12, 15-17;12"), [12, 15, 16, 17])
        for bad in ("a", "5-2", "1-x"):
            with self.assertRaises(ValueError): runner.parse_numbers(bad)
        self.assertEqual(parse_headers("Cookie: a=1; b=2\n\nAuthorization: Bearer x:y\nnonsense"), [["Cookie", "a=1; b=2"], ["Authorization", "Bearer x:y"]])
        f = {"req_headers": [["cookie", "c"], ["Accept", "*/*"], ["X-XSRF-TOKEN", "t"], ["authorization", "Bearer z"], ["content-type", "x"]]}
        self.assertEqual([k for k, _ in session_headers(f)], ["cookie", "X-XSRF-TOKEN", "authorization"])
        raw = runner.as_account(self.h.get(1), self.acc.get(self.b), self.acc.session_names())
        self.assertIn("Cookie: s=B", raw); self.assertIn("X-Csrf: tb", raw); self.assertNotIn("s=A", raw); self.assertNotIn("ta", raw)

    def test_full_run(self):
        rows = self.go()
        self.assertEqual(runner.JOB["error"], "")
        self.assertEqual(rows[1]["verdict"], runner.HELD)                      # B is refused A's private file
        self.assertEqual((rows[1]["base"]["status"], rows[1]["test"]["status"]), (200, 403))
        self.assertEqual(rows[2]["verdict"], runner.HIT)                       # the leaky endpoint answers B like A
        self.assertEqual(rows[3]["verdict"], runner.HIT)                       # public page: same answer - a lead to dismiss by hand
        self.assertEqual(rows[4]["verdict"], runner.SKIP); self.assertIn("DELETE", rows[4]["why"])
        self.assertEqual(rows[5]["verdict"], runner.VOID)                      # the owner got 404, so nothing to compare
        self.assertNotIn("DELETE", [m for m, *_ in SEEN])                      # nothing changing was sent
        self.assertEqual([s for s in SEEN if s[1] == "/files/12"], [("GET", "/files/12", "A", "ta"), ("GET", "/files/12", "B", "tb")])
        self.assertIn("made-up id", rows[1]["why"]); self.assertIn(("GET", "/files/99" + "9", "B", "tb"), SEEN)
        self.assertEqual(SEEN[:2], [("GET", "/me", "B", "tb"), ("GET", "/me", "A", "ta")])   # both sessions checked first
        self.assertTrue(all(f["tool"] == "abtest" for f in self.h.list({}) if f["id"] > 5))

    def test_own_profile_is_no_lead(self):
        self.h.save("me", "proxy", "GET", "https", "api.x.com", 443, "/me?full=1", "HTTP/1.1", [("cookie", "s=A")], b"", status=200,
                    resp_headers=[("Content-Type", "application/json")], resp_body=b'{"me": "A"}')
        n = self.h.id_of("me"); real, runner._similar = runner._similar, lambda a, b: 0.92
        try:
            row = self.go(numbers=[n])[n]; self.assertEqual(row["verdict"], runner.LOOK); self.assertIn("own profile", row["why"])
            self.assertIn("marker", self.go(numbers=[n], marker='"B"')[n]["why"])          # a marker still decides
        finally: runner._similar = real

    def test_marker_and_anon(self):
        rows = self.go(numbers=[2, 3], marker="PRIV-A", anon=True)
        self.assertIn("the marker", rows[2]["why"])
        self.assertEqual(rows[3]["verdict"], runner.OPEN)                     # public page: same answer with no login at all
        self.assertEqual(rows[2]["verdict"], runner.HIT)
        self.assertEqual(rows[2]["anon"]["status"], 401)

    def test_expired_session_stops_before_testing(self):
        self.acc.save(self.b, "B", [["Cookie", "s=OLD"]], "https://api.x.com/me")
        rows = self.go()
        self.assertIn("expired", runner.JOB["error"]); self.assertEqual(rows, {})
        self.assertEqual([p for _, p, *_ in SEEN], ["/me"])

    def test_stored_answer_as_baseline_and_changing(self):
        rows = self.go(numbers=[4], base_id=0, changing=True)                 # no owner account: the recorded answer is the baseline
        self.assertEqual(rows[4]["base"]["id"], 4)
        self.assertEqual(("DELETE", "/files/12", "B", "tb") in SEEN, True)
        self.assertEqual(rows[4]["verdict"], runner.UNSURE); self.assertIn("owner account", rows[4]["why"])   # the owner never proved it works

    def test_out_of_scope_and_rules(self):
        self.h.save("o", "proxy", "GET", "https", "other.org", 443, "/", "HTTP/1.1", [], b"", status=200, resp_headers=[], resp_body=b"x")
        rows = self.go(numbers=[6, 1])
        self.assertIn("out of scope", rows[6]["why"]); self.assertEqual(rows[1]["verdict"], runner.HELD)
        self.g.update({"rules_read": False})
        self.go(numbers=[1])
        self.assertIn("rules", runner.JOB["error"])

    def test_accounts_stay_with_their_program(self):
        self.g.activate("p", "y", "Y", "u", [("api.x.com", "web")]); self.g.update({"rules_read": True, "rate": 100})
        self.assertEqual(self.go(), {}); self.assertIn("another program", runner.JOB["error"]); self.assertEqual(SEEN, [])
        c = self.acc.save(0, "C", [["Cookie", "s=B"]], "")
        self.assertEqual(self.go(as_id=c), {}); self.assertIn("Save account", runner.JOB["error"])

    def test_a_login_is_not_tied_to_the_wrong_program(self):
        for ok in ("", "https://api.x.com/me", "not an address"): self.assertEqual(wrong_program(ok, self.g), "")
        for bad in ("https://other.com/me", "https://api.x.com.evil.com/me"): self.assertIn("another program", wrong_program(bad, self.g))
        self.assertEqual(wrong_program("https://other.com/me", Gate()), "")

    def test_refusals_need_proof(self):
        def f(status, text="", method="GET", path="/files/12"): return {"id": 1, "status": status, "error": "", "resp_len": len(text), "method": method, "path": path, "resp_body": {"text": text, "binary": False}}
        A, B = {"name": "A"}, {"name": "B"}
        go = lambda ghost, base=f(200, "x"), test=f(404, "nope"), src=f(200): runner._refusal(src, base, test, A, B, lambda who, flow: ghost)[0]
        self.assertEqual(go(f(404, "nope")), runner.HELD)
        self.assertEqual(go(f(500, "bad id")), runner.UNSURE); self.assertEqual(go(f(400, "bad id")), runner.HELD)   # answers differ: the object's existence leaks
        self.assertEqual(go(f(200, "x")), runner.UNSURE)
        self.assertEqual(go(f(404, "nope"), base=f(404)), runner.UNSURE)            # the owner's own object is gone
        self.assertEqual(go(f(404, "nope"), src=f(200, method="DELETE")), runner.UNSURE)
        self.assertEqual(runner.made_up_path("/a/12/b?x=1"), "/a/999/b?x=1")
        u = "/f/3f2b8c1e-9d4a-4b6c-8e2f-1a2b3c4d5e6f"; m = runner.made_up_path(u)
        self.assertEqual(len(m), len(u)); self.assertNotEqual(m, u); self.assertEqual((m[17], m[22]), ("4", "8"))
        self.assertEqual(runner.made_up_path("/settings/profile"), "")

    def test_judge(self):
        def f(status, text="", binary=False, n=None): return {"status": status, "error": "", "resp_len": len(text) if n is None else n, "resp_body": {"text": text, "binary": binary}}
        J = lambda a, b, m="": runner.judge(a, b, m)[0]
        self.assertEqual(J(f(200, "x" * 50), f(200, "x" * 50)), runner.HIT)
        self.assertEqual(J(f(200, "abc" * 30), f(200, "zzz" * 30)), runner.LOOK)
        self.assertEqual(J(f(200, "a"), f(302)), runner.LOOK)
        self.assertEqual(J(f(200, "a"), f(404)), runner.UNSURE)
        self.assertEqual(J(f(200, "a"), f(None)), runner.ERR)
        self.assertEqual(J(f(500, "a"), f(200, "a")), runner.VOID)
        self.assertEqual(J(f(204, ""), f(204, "")), runner.LOOK)               # empty success proves little
        self.assertEqual(J(f(200, "", True, 900), f(200, "", True, 900)), runner.HIT)
        self.assertEqual(J(f(500, "a"), f(200, "has PRIV-A inside"), "PRIV-A"), runner.HIT)


if __name__ == "__main__":
    unittest.main()

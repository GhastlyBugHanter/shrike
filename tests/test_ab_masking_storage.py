"""Regressions found in real use. One class per point."""
import http.client, http.server, json, os, sqlite3, sys, tempfile, threading, time, unittest
import _setup  # noqa: F401
from shrike.ab import runner
from shrike.ab.accounts import Accounts
from shrike.chat import tools
from shrike.proxy import scrub
from shrike.proxy.history import History
from shrike.repeater import effect, sender
from shrike.scope.gate import Blocked, Gate
from shrike.workspace.masking import Masker, hashed

NOTE = {}
MODE = {"m": "lock"}


class Target(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, code, body):
        raw = json.dumps(body).encode(); self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        who = {"s=A": "A", "s=B": "B"}.get(self.headers.get("Cookie", ""))
        if self.path == "/clock": return self.out(200, {"n": os.urandom(4).hex(), "text": NOTE["text"]})
        if self.path == "/other": return self.out(200, {"hello": "world"})
        if who != "A":
            if MODE["m"] == "leak" and self.path == "/notes/12": return self.out(403, {"error": "forbidden", "object": NOTE})
            return self.out(403, {"error": "forbidden", "id": "12"})
        self.out(200, NOTE)
    def do_PUT(self):
        who = {"s=A": "A", "s=B": "B"}.get(self.headers.get("Cookie", ""))
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        if who == "A" or MODE["m"] == "writes": NOTE.update(body)
        if who == "A": return self.out(200, {"ok": True})
        self.out(200 if MODE["m"] == "pretends" else 403, {"error": "forbidden"})


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target); threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        port, cls._old = cls.srv.server_address[1], sender._connect
        sender._connect = lambda s, h, p: http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    @classmethod
    def tearDownClass(cls): sender._connect = cls._old; cls.srv.shutdown(); cls.srv.server_close()

    def setUp(self):
        NOTE.clear(); NOTE.update(id=12, text="Hemlig anteckning från A", owner="anna@example.com"); MODE["m"] = "lock"
        self.dir = tempfile.TemporaryDirectory(); self.db = os.path.join(self.dir.name, "h.sqlite"); self.h = History(self.db); acc = Accounts(self.h)
        self.g = Gate(); self.g.activate("p", "x", "X", "u", [("api.x.com", "web")]); self.g.update({"rules_read": True, "rate": 100})
        self.a, self.b = acc.save(0, "A", [["Cookie", "s=A"]], ""), acc.save(0, "B", [["Cookie", "s=B"]], "")
        self.h.db.execute("UPDATE accounts SET program='p:x'"); self.h.db.commit()
        for i, (m, p, b) in enumerate([("PUT", "/notes/12", b'{"text":"Ny text"}'), ("GET", "/notes/12", b""), ("GET", "/clock", b""), ("GET", "/other", b""), ("GET", "/notes/12/delete", b"")], 1):
            self.h.save("u%d" % i, "proxy", m, "https", "api.x.com", 443, p, "HTTP/1.1", [("Cookie", "s=A"), ("Content-Type", "application/json")], b, status=200, resp_headers=[], resp_body=b"{}")
    def tearDown(self): self.h.close(); self.dir.cleanup()

    def go(self, numbers, **spec):
        runner.start(self.db, self.g, dict({"numbers": numbers, "as_id": self.b, "base_id": self.a, "anon": False, "changing": True, "marker": "", "check": 0}, **spec))
        for _ in range(400):
            if not runner.JOB["running"]: break
            time.sleep(0.02)
        return runner.JOB["rows"][0] if runner.JOB["rows"] else runner.JOB["error"]


class Writes(Base):
    def test_a_refused_write_proves_nothing_alone(self):
        for m in ("lock", "writes"):
            MODE["m"] = m; r = self.go([1]); self.assertEqual(r["verdict"], runner.UNSURE); self.assertIn("check request", r["why"])

    def test_with_a_reading(self):
        self.assertEqual(self.go([1], check=2)["verdict"], runner.HELD); self.assertEqual(NOTE["text"], "Ny text")
        NOTE["text"] = "Hemlig"; MODE["m"] = "writes"; r = self.go([1], check=2); self.assertEqual(r["verdict"], runner.HIT); self.assertIn("changed", r["why"]); self.assertEqual(r["test"]["status"], 403)
        NOTE["text"] = "Hemlig"; MODE["m"] = "pretends"; self.assertEqual(self.go([1], check=2)["verdict"], runner.LOOK)

    def test_a_reading_that_cannot_tell(self):
        NOTE["text"] = "Ny text"; r = self.go([1], check=2); self.assertEqual(r["verdict"], runner.UNSURE); self.assertIn("does not show", r["why"])       # the value was there already
        n = self.h.count(); r = self.go([1], check=3); self.assertEqual(r["verdict"], runner.UNSURE); self.assertEqual(self.h.count(), n + 2)          # a clock: nothing was written at all
        self.assertEqual(self.go([1], check=4)["verdict"], runner.UNSURE)
        self.assertIn("GET", self.go([1], check=1)); self.assertIn("owner account", self.go([1], check=2, base_id=0))


class Leaks(Base):
    def test_the_object_inside_a_refusal(self):
        r = self.go([2]); self.assertEqual(r["verdict"], runner.HELD)
        MODE["m"] = "leak"; r = self.go([2]); self.assertEqual(r["verdict"], runner.HIT); self.assertIn("text", r["why"])

    def test_judge(self):
        f = lambda st, t: {"status": st, "error": "", "resp_len": len(t), "resp_body": {"text": t, "binary": False}}
        own = f(200, '{"id":12,"text":"Hemlig anteckning från A","owner":"anna@example.com","status":"active"}')
        J = lambda t, st=403, **k: runner.judge(own, f(st, t), **k)
        for st in (401, 403, 404, 400, 500): self.assertEqual(J('{"error":"no","object":{"text":"Hemlig anteckning från A"}}', st)[0], runner.HIT)
        self.assertEqual(J('Åtkomst nekad för anna@example.com')[0], runner.HIT)
        self.assertEqual(J('{"error":"forbidden","status":"active","id":12}')[0], runner.HELD)
        self.assertEqual(J('{"error":"no access to anna@example.com"}', sent="/u?mail=anna%40example.com")[0], runner.HELD)        # only an echo
        self.assertEqual(J('{"help":"Hemlig anteckning från A"}', ignore='{"help":"Hemlig anteckning från A"}')[0], runner.HELD)   # comes back for any id


class Empty(unittest.TestCase):
    def test_empty_lists(self):
        for t in ("[]", "{}", "null", '{"items":[],"total":0,"page":1}', '{"data":{"notes":[]},"status":"ok"}', '{"data":null}', '{"items":[],"next":null,"limit":20}'): self.assertTrue(runner.nothing_in(t), t)
        for t in ('[{"id":1}]', '{"orders":[],"balance":900}', '{"items":[],"owner":"anna"}', '{"ok":true}', "hello", ""): self.assertFalse(runner.nothing_in(t), t)
        f = lambda t: {"status": 200, "error": "", "resp_len": len(t), "resp_body": {"text": t, "binary": False}}
        self.assertEqual(runner.judge(f('{"items":[],"total":0}'), f('{"items":[],"total":0}'))[0], runner.UNSURE); self.assertEqual(runner.judge(f('[{"id":1,"n":"x"}]'), f('[{"id":1,"n":"x"}]'))[0], runner.HIT)


class Effects(Base):
    def test_words(self):
        for m, p in (("GET", "/notes/12/delete"), ("GET", "/account/deleteUser?id=1"), ("GET", "/logout"), ("GET", "/user/sign-out"), ("GET", "/x?action=cancel"), ("GET", "/api?_method=DELETE"), ("GET", "/g?query=mutation%7Ba%7D"), ("HEAD", "/orders/7/refund"), ("POST", "/x")):
            self.assertTrue(effect.reason(m, p), p)
        for p in ("/notes/12", "/orders?status=cancelled", "/deleted-items", "/js/delete-modal.js", "/catalogue", "/blog/logging", "/x?q=delete"): self.assertEqual(effect.reason("GET", p), "", p)
        self.assertEqual(effect.reason("POST", "/graphql", '{"query":"query{me{id}}"}'), ""); self.assertTrue(effect.reason("POST", "/graphql", '{"query":"mutation{x}"}'))
        self.assertTrue(effect.reason("GET", "/x", "", [("X-HTTP-Method-Override", "DELETE")]))

    def test_tools_ask_first(self):
        c = {"history_db": self.db, "gate": self.g}; n = self.h.count()
        with self.assertRaises(ValueError) as e: tools.run("send_as", {"flow_id": 5, "account": "A"}, c)
        self.assertIn("delete", str(e.exception)); self.assertEqual(self.h.count(), n)
        self.assertEqual(self.go([5], changing=False)["verdict"], runner.SKIP); self.assertEqual(self.h.count(), n)
        tools.run("send_as", {"flow_id": 5, "account": "A", "changing": True}, c); self.assertEqual(self.h.count(), n + 1)

    def test_a_foreign_host_must_be_meant(self):
        c = {"history_db": self.db, "gate": self.g}; n = self.h.count()
        send = lambda raw, **k: tools.run("repeater_send", dict({"target": "https://api.x.com", "raw": raw}, **k), c)
        for raw in ("GET / HTTP/1.1\nHost: evil.com\n\n", "GET https://evil.com/ HTTP/1.1\n\n", "GET / HTTP/1.1\nHost: api.x.com\nhost: evil.com\n\n"):
            with self.assertRaises(ValueError): send(raw)
        self.assertEqual(self.h.count(), n)
        send("GET / HTTP/1.1\nHost: api.x.com:443\n\n"); send("GET / HTTP/1.1\nHost: evil.com\n\n", foreign_host=True); self.assertEqual(self.h.count(), n + 2)
        self.g.update({"exclude": ["staging.x.com"]})
        with self.assertRaises(ValueError): send("GET / HTTP/1.1\nHost: staging.x.com\n\n", foreign_host=True)
        with self.assertRaises(Blocked): sender.prepare("https://api.x.com", "GET / HTTP/1.1\nHost: staging.x.com\n\n", self.g)


class Prose(unittest.TestCase):
    def test_hidden(self):
        for t, *parts in (("Your login code is 482913", "482913"), ("482 913 är din inloggningskod", "482 913"), ('{"m":"Reservkoder:\\n1. 12345678\\n2. 87654321"}', "12345678", "87654321"),
                          ("<h3>Your recovery codes</h3><ul><li>a1b2c-d3e4f</li><li>g5h6i-j7k8l</li></ul>", "a1b2c", "g5h6i"), ("https://x.com/invite/AbC3dEfG9", "AbC3dEfG9"),
                          ("Ange 482913 för att logga in", "482913"), ("Ditt lösenord är Sommar2026!", "Sommar2026"), ("Your sign-in code:\n\n  482-913\n", "482-913")):
            c = Masker(label=hashed).clean(t)
            for x in parts: self.assertNotIn(x, c)
    def test_shown(self):
        for t in ("error code: 1234", "The status code is 404", "Your order 482913 has shipped", "promo code SUMMER20", "/invite/settings", "Password is required", '{"error_code":4001}', "/login/oauth2"): self.assertEqual(Masker(label=hashed).clean(t), t)
    def test_quick_on_large_scripts(self):
        t = time.time(); Masker(label=hashed).clean('var code=function(a){return a.code||"code"};' * 20000); self.assertLess(time.time() - t, 15)


class Rights(unittest.TestCase):
    RULES = "Inga skannrar, egna testkonton, markör BB-me och högst 3 anrop per sekund."
    PAGE = ["Do not use automated scanners against production.", "Testing is limited to accounts that you own.", "Rate limit: 3 requests per second."]

    def gate(self): g = Gate(); g.activate("p", "x", "X", "u", [("*.x.com", "web"), ("app.y.com", "web")]); return g

    def test_hosts_wait_for_a_yes(self):
        g = self.gate(); said, wait = g.ai_change({"add": ["*.google.com", "api.x.com"], "why": "hittepå"})
        self.assertEqual(said, []); self.assertEqual(len(wait), 1); self.assertNotIn("api.x.com", wait[0]); self.assertFalse(g.in_scope("mail.google.com")); self.assertTrue(g.in_scope("api.x.com"))
        g.ai_change({"add": ["*.google.com"], "why": "igen"}); self.assertEqual(len(g.view()["ai_ask"]), 1)
        x = g.view()["ai_ask"][0]; self.assertIn("hittepå", x["why"]); g.answer(x["id"], False); self.assertFalse(g.in_scope("mail.google.com")); self.assertIn("said no", g.view()["ai_log"][-1]["text"])
        g.ai_change({"add": ["new.z.com"], "why": "sidan"}); g.answer(g.view()["ai_ask"][0]["id"], True); self.assertTrue(g.in_scope("new.z.com")); self.assertEqual(g.view()["ai_ask"], [])
        with self.assertRaises(ValueError): g.answer(1, True)

    def test_a_question_dies_with_its_program(self):
        g = self.gate(); g.ai_change({"add": ["new.z.com"], "why": "x"}); g.activate("p", "o", "O", "u", [("o.com", "web")]); self.assertEqual(g.view()["ai_ask"], [])

    def test_marker(self):
        g = self.gate(); g.ai_change({"marker": "BB-me", "why": "x"}); self.assertEqual(g.marker, "BB-me")
        for new in ("", "other"): g.ai_change({"marker": new, "why": "x"}); self.assertEqual(g.marker, "BB-me")
        g.answer(g.view()["ai_ask"][1]["id"], True); self.assertEqual(g.marker, "other")

    def test_rules_need_the_page(self):
        g = self.gate(); lorem = "Lorem ipsum dolor sit amet, consectetur adipiscing elit sed do."
        for q in ([], [lorem], [lorem, lorem], ["short", "x"]):
            with self.assertRaises(ValueError): g.ai_rules(lorem, None, q, self.PAGE)
        with self.assertRaises(ValueError): g.ai_rules(lorem, None, [lorem, lorem[::-1]], self.PAGE)
        self.assertFalse(g.d["rules_read"]); self.assertTrue(g.ai_rules(self.RULES, 3, self.PAGE[:2], self.PAGE)); self.assertTrue(g.d["rules_read"]); self.assertEqual(g.d["rate"], 3)

    def test_rules_without_a_copy_wait(self):
        g = self.gate(); self.assertFalse(g.ai_rules(self.RULES, 3, self.PAGE[:2])); self.assertFalse(g.d["rules_read"]); self.assertEqual(g.d["rate"], 5)
        g.answer(g.view()["ai_ask"][0]["id"], True); self.assertTrue(g.d["rules_read"]); self.assertEqual(g.d["rate"], 3); self.assertTrue(g.d["rules_by"]["ok"])


class Storage(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.db = os.path.join(self.dir.name, "h.sqlite"); self.h = History(self.db)
        body = os.urandom(20000)
        for i in range(150): self.h.save("u%d" % i, "proxy", "GET", "https", "a.com", 443, "/%d" % i, "HTTP/1.1", [], b"", status=200, resp_headers=[], resp_body=b"x")
        self.h.db.execute("UPDATE flows SET resp_body=?", (body,)); self.h.db.commit()
    def tearDown(self): self.h.close(); self.dir.cleanup()

    def test_packing_does_not_claim_what_it_did_not_do(self):
        self.h.db.execute("PRAGMA wal_checkpoint(TRUNCATE)"); before = os.path.getsize(self.db)
        self.h.db.execute("PRAGMA busy_timeout=300"); r = sqlite3.connect(self.db); r.execute("BEGIN"); r.execute("SELECT COUNT(*) FROM flows").fetchone(); old, scrub.PACK_WAIT = scrub.PACK_WAIT, 1.5
        try: d = scrub.share_bodies(self.h.db)
        finally: scrub.PACK_WAIT = old
        self.assertEqual((d["moved"], d["packed"]), (150, False)); self.assertIn("kept reading the database", scrub.WHY[0]); self.assertGreaterEqual(os.path.getsize(self.db), before)
        r.close(); d = scrub.share_bodies(self.h.db); self.assertTrue(d["packed"]); self.assertLess(os.path.getsize(self.db), before / 10); self.assertEqual(len(self.h.resp_bytes(77)), 20000)

    def test_waits_for_a_short_reader(self):
        r = sqlite3.connect(self.db, check_same_thread=False); r.execute("BEGIN"); r.execute("SELECT COUNT(*) FROM flows").fetchone(); threading.Timer(1.5, r.close).start()
        self.assertTrue(scrub.share_bodies(self.h.db)["packed"])

    def test_a_search_says_how_far_it_got(self):
        self.h.db.execute("UPDATE flows SET resp_body=? WHERE id=3", (b"y" * 2000 + b"NEEDLE",)); self.h.db.commit(); seen, before, rounds = [], 0, 0
        while True:
            rows = self.h.list({"q": "NEEDLE", "deep": "1", "before": before}, budget=0.0001); seen += [r["id"] for r in rows]; before = self.h.searched_to; rounds += 1
            if not before: break
        self.assertEqual(seen, [3]); self.assertGreater(rounds, 2)
        self.assertEqual([r["id"] for r in self.h.list({"q": "NEEDLE", "deep": "1"})], [3]); self.assertEqual(self.h.searched_to, 0)

    def test_searches_stop_for_the_packing(self):
        History.interrupt = staticmethod(lambda: "packas om")
        try:
            with self.assertRaises(RuntimeError): self.h.list({"q": "NEEDLE", "deep": "1"})
        finally: History.interrupt = None

    def test_body_search(self):
        self.h.db.execute("UPDATE flows SET resp_body=? WHERE id=9", (b"a" * 400000 + b' {"access_token":"tok_abcdef1234567890","x":"NEEDLE"} ' + b"b" * 400000,)); self.h.db.commit()
        d = json.loads(tools.run("body_search", {"q": "NEEDLE"}, {"history_db": self.db, "gate": Gate()}))
        self.assertTrue(d["complete"]); self.assertEqual(d["rows"][0]["flow"], 9); self.assertIn("NEEDLE", d["rows"][0]["hits"][0]["text"]); self.assertNotIn("tok_abc", json.dumps(d))


if __name__ == "__main__":
    unittest.main()

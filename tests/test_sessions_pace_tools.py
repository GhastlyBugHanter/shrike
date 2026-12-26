"""Shared pace, program switch, exact bodies, storage, sessions, masking, tools."""
import asyncio, json, os, subprocess, sys, tempfile, threading, time, unittest
import _setup  # noqa: F401
from shrike import instances, jobs
from shrike.ab import who
from shrike.ab.accounts import Accounts
from shrike.chat import tools
from shrike.insight import coverage, passive, surface
from shrike.proxy import scrub
from shrike.proxy.history import BLOB_MIN, History, Writer
from shrike.repeater import body, h2raw, rawsend, sender
from shrike.scope.gate import Gate
from shrike.scope.pace import Pacer
from shrike.workspace import check, export, masking

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")


def gate(**kw):
    g = Gate(); g.activate("p", "x", "X", "u", [("api.x.com", "web")]); g.update(dict({"rules_read": True, "rate": 100}, **kw)); return g


def save(h, uid, path="/a", resp=b"", mime="application/json", req=b"", headers=(), method="GET", **kw):
    h.save(uid, kw.pop("tool", "proxy"), method, "https", kw.pop("host", "api.x.com"), 443, path, "HTTP/1.1", list(headers), req, status=kw.pop("status", 200),
           resp_headers=[("Content-Type", mime)] + kw.pop("rh", []), resp_body=resp, **kw)
    return h.id_of(uid)


class PaceAndScope(unittest.TestCase):
    def test_browser_and_tools_share_one_limit(self):
        g, sent, end = gate(rate=20), [], time.time() + 1.5
        def tool():
            while time.time() < end: g.wait("api.x.com"); sent.append(time.time())
        async def browser():
            while time.time() < end: await g.wait_async("api.x.com"); sent.append(time.time())
        T = [threading.Thread(target=tool), threading.Thread(target=lambda: asyncio.run(browser()))]
        [t.start() for t in T]; [t.join() for t in T]
        self.assertLessEqual(max(sum(1 for b in sent if a <= b < a + 1) for a in sent), 20)

    def test_a_slow_booking_or_connection_does_not_slip(self):
        import random
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            p, sent, real, rnd = Pacer(os.path.join(d, "p.sqlite")), [], Pacer._book, random.Random(4)
            def slow(self, key, plan):
                r = real(self, key, plan); time.sleep(rnd.choice((0, 0, 0.04))); return r        # the note is saved slowly now and then
            Pacer._book = slow
            try:
                for _ in range(50):
                    p.wait("k", 5); time.sleep(rnd.choice((0, 0.12))); sent.append(time.time()); p.sent("k", 5)      # and so is connecting
            finally: Pacer._book = real
        self.assertLessEqual(max(sum(1 for b in sent if a <= b < a + 1) for a in sent), 5)

    def test_several_tools_at_once_with_slow_connections(self):
        import random
        g, sent, rnd, end = gate(rate=5), [], random.Random(2), time.time() + 9
        def tool():
            while time.time() < end:
                sender.ready(g, "api.x.com", lambda: time.sleep(rnd.choice((0.02, 0.4, 0.9))), lambda c: None); sent.append(time.time()); g.sent("api.x.com")
        T = [threading.Thread(target=tool) for _ in range(5)]; [t.start() for t in T]; [t.join() for t in T]
        self.assertGreater(len(sent), 30); self.assertLessEqual(max(sum(1 for b in sent if a <= b < a + 1) for a in sent), 5)

    def test_two_processes_share_one_limit(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            code = ("import sys,time;sys.path.insert(0,%r);from shrike.scope.pace import Pacer;p=Pacer(%r);e=time.time()+1.5\n"
                    "while time.time()<e: p.wait('k',20); print(time.time())" % (ROOT, os.path.join(d, "pace.sqlite")))
            ps = [subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True) for _ in range(2)]
            ts = sorted(float(x) for p in ps for x in p.communicate()[0].split())
        self.assertGreater(len(ts), 15)
        self.assertLessEqual(max(sum(1 for b in ts if a <= b < a + 1) for a in ts), 20)

    def test_per_host_or_whole_program(self):
        g = gate()
        self.assertEqual(g.pace_key("a.x.com"), g.pace_key("b.x.com"))
        g.update({"pace_per": "host"}); self.assertNotEqual(g.pace_key("a.x.com"), g.pace_key("b.x.com"))
        g.update({"rate": float("nan")}); self.assertEqual(g.d["rate"], 100)

    def test_switch_starts_clean_and_comes_back(self):
        g = gate(marker="m1", include=["extra.x.com"], exclude=["no.x.com"], strict=True, allow=["cdn.net"], rate=2)
        g.activate("p", "y", "Y", "u", [("y.com", "web")])
        self.assertEqual((g.marker, g.d["include"], g.d["exclude"], g.d["strict"], g.d["allow"], g.d["rate"], g.d["rules_read"]), ("", [], [], False, [], 5.0, False))
        self.assertFalse(g.in_scope("extra.x.com")); self.assertNotIn("saved", g.view())
        g.activate("p", "x", "X", "u", [("api.x.com", "web")])
        self.assertEqual((g.marker, g.d["include"], g.d["rate"], g.d["rules_read"]), ("m1", ["extra.x.com"], 2.0, False))

    def test_strict_mode_and_exceptions(self):
        g = gate(exclude=["no.x.com"], allow=["*.gstatic.com"])
        self.assertTrue(g.connect_block("no.x.com")); self.assertFalse(g.connect_block("cdn.net"))      # exceptions always, the rest only in strict mode
        g.update({"strict": True})
        self.assertTrue(g.connect_block("cdn.net")); self.assertFalse(g.connect_block("fonts.gstatic.com")); self.assertFalse(g.connect_block("api.x.com"))
        self.assertFalse(g.permit_tool("fonts.gstatic.com")[0])                                          # never open to tools
        g.update({"exclude": ["fonts.gstatic.com"]}); self.assertTrue(g.connect_block("fonts.gstatic.com"))

    def test_raw_sends_carry_the_marker(self):
        g = gate(marker="BB-me")
        self.assertIn(b"User-Agent: Z BB-me\r\n", rawsend.build("GET / HTTP/1.1\nHost: api.x.com\nUser-Agent: Z\n\n", g)[5])
        self.assertIn(b"User-Agent: BB-me\r\n", rawsend.build("GET / HTTP/1.1\nHost: api.x.com\n\n", g)[5])
        self.assertIn(("User-Agent", "BB-me"), h2raw.build("GET / HTTP/2\nHost: api.x.com\n\n", g)[2])


class Bodies(unittest.TestCase):
    MP = b'--B\r\nContent-Disposition: form-data; name="f"; filename="a.png"\r\n\r\n\x89PNG\x00\r\n\xff\r\n--B\r\nContent-Disposition: form-data; name="t"\r\n\r\nl1\r\nl2\nl3\r\n--B--\r\n'
    CT = "multipart/form-data; boundary=B"

    def test_round_trips(self):
        for raw, ct in ((self.MP, self.CT), (b"a\r\nb\r\n", "text/csv"), (b"\x00\x01bin", "application/x"), (b'{"a":1}', "application/json"), (b"", ""), (b"x" * 2_000_000, "text/plain"), ("å".encode(), "")):
            self.assertEqual(body.to_bytes(body.to_text(raw, ct).replace("\r\n", "\n"), ct, raw), raw)

    def test_edit_one_part_keeps_the_rest(self):
        t = body.to_text(self.MP, self.CT).replace("a.png", "b.svg")
        self.assertEqual(body.to_bytes(t, self.CT, self.MP), self.MP.replace(b"a.png", b"b.svg"))
        self.assertEqual(body.to_bytes("--B\nContent-Disposition: form-data; name=\"q\"\n\nv\n--B--\n", self.CT), b'--B\r\nContent-Disposition: form-data; name="q"\r\n\r\nv\r\n--B--\r\n')

    def test_refuses_what_it_cannot_send_truthfully(self):
        with self.assertRaises(ValueError): body.to_bytes(body.to_text(b"\x00", ""), "")                  # the original is gone
        with self.assertRaises(ValueError): body.to_bytes("abc", "", b"abc", 999)                          # it was cut when stored
        with self.assertRaises(ValueError): sender.prepare("https://api.x.com", "POST /l HTTP/1.1\n\n{\"password\":\"[maskerat]\"}", gate())
        with self.assertRaises(ValueError): sender.prepare("https://api.x.com", "POST /l HTTP/1.1\n\npassword=%5Bmaskerat%5D", gate())


class Storage(unittest.TestCase):
    def setUp(self): self.h = History(":memory:")

    def test_same_body_is_stored_once(self):
        big = b"var x=1;" * 5000
        a, b = save(self.h, "a", resp=big, mime="text/javascript"), save(self.h, "b", resp=big, mime="text/javascript")
        self.assertEqual(self.h.db.execute("SELECT COUNT(*) FROM blobs").fetchone()[0], 1)
        self.assertEqual((self.h.resp_bytes(a), self.h.get(b, full=True)["resp_body"]["text"].encode()), (big, big))
        scrub.delete(self.h.db, host="api.x.com"); self.assertEqual(self.h.db.execute("SELECT COUNT(*) FROM blobs").fetchone()[0], 0)

    def legacy(self, n, raw):
        self.h.db.execute("INSERT INTO flows(uid,ts,host,path,status,mime,req_headers,resp_headers,resp_body,resp_len) VALUES(?,1,'api.x.com','/o',200,'x','[]','[]',?,?)", ("old%d" % n, raw, len(raw)))
        self.h.db.commit(); return self.h.id_of("old%d" % n)

    def test_shrink_loses_nothing(self):
        raws = [os.urandom(BLOB_MIN + 5), b"a" * 9000, b"a" * 9000, b"tiny", b"\x00" * 5000]
        ids = [self.legacy(i, r) for i, r in enumerate(raws)]
        r = scrub.share_bodies(self.h.db); self.assertEqual(r["moved"], 4)
        self.assertEqual([self.h.resp_bytes(i) for i in ids], raws); self.assertEqual(scrub.share_bodies(self.h.db)["moved"], 0)

    def test_shrink_can_be_stopped(self):
        ids = [self.legacy(i, os.urandom(2000)) for i in range(120)]; before = [self.h.resp_bytes(i) for i in ids]
        def stop(**kw): raise jobs.Stopped()
        with self.assertRaises(jobs.Stopped): scrub.share_bodies(self.h.db, stop)
        self.h.db.rollback(); self.assertEqual([self.h.resp_bytes(i) for i in ids], before)

    def test_archive_moves_and_keeps_what_you_saved(self):
        a, b = save(self.h, "a", resp=b"q" * 3000, ts=5.0), save(self.h, "b", resp=b"q" * 3000); c = save(self.h, "c", host="other.com")
        self.h.save_ws("a", True, True, b"hej", 5.0); self.h.set_label(b, note="viktig")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            p = os.path.join(d, "h.sqlite"); r = scrub.move_to(self.h.db, p, host="api.x.com")
            self.assertEqual((r["moved"], r["kept"]), (2, 1)); o = History(p)
            self.assertEqual((o.count(), o.resp_bytes(a), o.get(a)["ws"][0]["text"]), (2, b"q" * 3000, "hej"))
            self.assertEqual(sorted(x["id"] for x in self.h.list({})), [b, c]); self.assertEqual(self.h.resp_bytes(b), b"q" * 3000); o.close()

    def test_mask_reaches_shared_bodies(self):
        secret = json.dumps({"token": "SECRETSECRET", "pad": "x" * 3000}).encode()
        ids = [save(self.h, str(i), resp=secret) for i in range(3)]
        self.assertEqual(scrub.mask(self.h.db, "secrets")["masked"], 3)
        for i in ids: self.assertNotIn(b"SECRETSECRET", self.h.resp_bytes(i))
        self.assertEqual(self.h.db.execute("SELECT COUNT(*) FROM blobs").fetchone()[0], 1)

    def test_search_filters(self):
        now = time.time(); a = save(self.h, "a", "/one", resp=b"NEEDLE" + b" " * 3000, ts=now - 100, who="A"); b = save(self.h, "b", "/two", ts=now, who="B", tool="repeater")
        got = lambda **q: [r["id"] for r in self.h.list({k: str(v) for k, v in q.items()})]
        self.assertEqual((got(q="NEEDLE", deep=1), got(who="B"), got(tool="repeater"), got(since=now - 50), got(until=now - 50), got(status=200), got(status=404)), ([a], [b], [b], [b], [a], [b, a], []))
        self.assertEqual(got(who="-"), [])

    def test_writer_survives_a_locked_database(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            p = os.path.join(d, "h.sqlite"); h = History(p); w = Writer(p, lambda: "p:x")
            h.db.execute("BEGIN IMMEDIATE"); t = time.time()
            for i in range(20): w.save("u%d" % i, "proxy", "GET", "https", "h", 443, "/%d" % i, "", [], b"", status=200, resp_body=b"z" * 2000)
            self.assertLess(time.time() - t, 0.5); time.sleep(0.3); h.db.execute("COMMIT")
            self.assertTrue(w.flush()); self.assertEqual((h.count(), h.list({})[0]["program"]), (20, "p:x")); h.close()


class Labels(unittest.TestCase):
    known = [("A", [["Cookie", "session=AAAAAAAA; theme=darkdark"]]), ("B", [["Cookie", "session=BBBBBBBB; theme=darkdark"], ["Authorization", "Bearer bbb"]])]

    def test_match(self):
        m = lambda *h: who.match(h, self.known)
        self.assertEqual(m(("cookie", "session=AAAAAAAA")), "A"); self.assertEqual(m(("authorization", "Bearer bbb")), "B")
        self.assertEqual(m(("Accept", "x")), who.NONE); self.assertEqual(m(("Cookie", "session=CCCCCCCC")), "")
        self.assertEqual(m(("Cookie", "theme=darkdark")), "")                                              # shared by both: proves nothing

    def test_profile_is_used_when_the_login_is_not_recognised(self):
        h = History(":memory:"); acc = Accounts(h); acc.save(0, "B", [["Cookie", "session=BBBBBBBB"]], "")
        lab = lambda hs: who.label(h.db, hs, "A")
        self.assertEqual((lab([("Cookie", "session=NEWNEWNEW")]), lab([("Cookie", "session=BBBBBBBB")]), lab([])), ("A", "B", who.NONE))


class Secrets(unittest.TestCase):
    JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlMTIz"

    def flow(self):
        h = History(":memory:")
        i = save(h, "a", "/cb?access_token=urltok-12345678&page=2", method="POST", req=b'{"password2":"x","otp":123456,"new_password":"hunter2","tokenType":"Bearer","code":"INVALID"}',
                 headers=[("Cookie", "sid=short; big=cookievalue123456"), ("Authorization", "Bearer " + self.JWT), ("X-Api-Key", "k1")],
                 resp=json.dumps({"api_key": "sdk-11111111-2222-3333-4444-555555555555", "echo": "cookievalue123456", "nested": json.dumps({"refresh_token": "refr3shrefr3sh"}), "name": "Eva", "limit": 5}).encode())
        return h, i

    LEAK = ("urltok-12345678", "hunter2", "123456,", "short", "cookievalue123456", "c2lnbmF0dXJlMTIz", "sdk-11111111", "refr3shrefr3sh")

    def test_evidence(self):
        h, i = self.flow(); t = export.evidence_text("t", "p", [h.get(i)])
        for s in self.LEAK: self.assertNotIn(s, t)
        for s in ("page=2", '"name": "Eva"', '"limit": 5', '"tokenType":"Bearer"', '"code":"INVALID"', "UTC"): self.assertIn(s, t)
        self.assertIn("cookievalue123456", export.evidence_text("t", "p", [h.get(i)], keep=["cookievalue123456"]))

    def test_the_assistant_never_sees_them_but_can_reuse_them(self):
        h, i = self.flow(); f = h.get(i); t = tools.fmt_flow(f)
        for s in self.LEAK + ("k1",): self.assertNotIn(s, t)
        lab = masking.hashed("urltok-12345678"); self.assertIn(lab, t)
        self.assertIn("urltok-12345678", tools._unmask("GET /cb?access_token=%s HTTP/1.1\nCookie: [dold]\n\n" % lab, f))
        with self.assertRaises(ValueError): tools._unmask("GET /%s HTTP/1.1\n\n" % masking.hashed("other"), f)


class Tools(unittest.TestCase):
    def test_changing_requests_need_a_word(self):
        ok = lambda m, a, b="": tools._changing(m, a, b)
        ok("GET", {}); ok("DELETE", {"changing": True}); ok("POST", {}, '{"query":"query Me { me { id } }"}'); ok("POST", {}, '{"query":"{ me { id } }"}')
        for m, b in (("DELETE", ""), ("POST", "{}"), ("POST", '{"query":"mutation X { y }"}'), ("POST", '{"query":"query A { a } mutation B { b }"}'), ("POST", '[{"query":"{a}"}]')):
            with self.assertRaises(ValueError): ok(m, {}, b)

    def test_mcp_lists_every_tool_with_shrike_off(self):
        env = {k: v for k, v in os.environ.items() if k != "SHRIKE_URL"}; env["SHRIKE_URL"] = "http://127.0.0.1:9"
        msgs = [{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "status", "arguments": {}}}]
        p = subprocess.run([sys.executable, os.path.join(ROOT, "shrike", "chat", "mcp_server.py")], input="\n".join(map(json.dumps, msgs)) + "\n", capture_output=True, text=True, encoding="utf-8", env=env, timeout=30)
        a, b = [json.loads(x)["result"] for x in p.stdout.splitlines()]
        self.assertEqual(len(a["tools"]), len(tools.TOOLS) + 1); self.assertTrue(b["isError"]); self.assertIn("Shrike", b["content"][0]["text"])

    def test_diff_ignores_what_always_changes(self):
        h = History(":memory:"); ctx = {"history_db": ":memory:", "gate": gate(), "open": lambda: h}; h.close = lambda: None
        save(h, "a", resp=b'{"id":1,"at":"2026-12-23T01:02:03Z","url":"https://s/x?X-Amz-Signature=abc"}'); save(h, "b", resp=b'{"at":"2026-12-24T09:02:03Z","id":1,"url":"https://s/x?X-Amz-Signature=def"}')
        self.assertTrue(json.loads(tools.run("flow_diff", {"a": 1, "b": 2}, ctx))["same"])


class Reading(unittest.TestCase):
    def test_keys_far_into_a_script_are_found(self):
        h = History(":memory:"); save(h, "a", "/app.js", mime="application/javascript", resp=b"a " * 300000 + b' addEventListener("message",e=>go(e.data)); k="AKIAABCDEFGHIJKLMNOP"')
        passive.Passive(h).scan(); rules = {r["rule"] for r in passive.Passive(h).list()}
        self.assertIn("Possible secret in the response", rules); self.assertIn("Message listener without a visible sender check", rules)

    def test_names_added_by_a_release_stand_out(self):
        h = History(":memory:"); now = time.time(); surface._cache.update(stamp=None, data=None)
        save(h, "a", "/a1.js", mime="application/javascript", resp=b'fetch("/api/v1/old/thing")' + b" " * 300, ts=now - 5 * 86400)
        save(h, "b", "/a2.js", mime="application/javascript", resp=b'fetch("/api/v1/old/thing");fetch("/api/v2/new/thing")' + b" " * 300, ts=now)
        it = {i["value"]: i["fresh"] for i in surface.report(h, gate())["items"]}
        self.assertEqual(it, {"/api/v1/old/thing": False, "/api/v2/new/thing": True})

    def test_old_against_new(self):
        h = History(":memory:"); surface._cache.update(stamp=None, data=None)
        save(h, "a", "/account/email", method="POST", req=b'{"email":"a","current_password":"[maskerat]"}'); save(h, "b", "/v2/profile", method="PATCH", req=b'{"email":"a"}'); save(h, "c", "/login", method="POST", req=b'{"email":"a","password":"b"}')
        c = [x for x in surface.report(h, gate())["compare"] if x["topic"] == "email"][0]
        self.assertEqual(([r["label"] for r in c["with"]], [r["label"] for r in c["without"]]), (["/account/email"], ["/v2/profile"]))

    def test_coverage_file(self):
        d = coverage.parse("# T\n## Coverage (x)\n| Area | Class | Status | Note |\n|--|--|--|--|\n| A | Held one | Held | n |\n| A | Open one | Not yet | |\n## Feature map\n| Feature | Status | Note |\n|--|--|--|\n| Login | Surface | x |\n## Closed, do not retest\n- one\n")
        self.assertEqual(([r["name"] for r in d["matrix"]], d["features"][0]["status"], d["closed"]), (["Open one", "Held one"], "Surface", ["one"]))

    def test_report_check(self):
        h, g = History(":memory:"), gate(marker="BB", rate=2); now = time.time()
        for i in range(5): save(h, "u%d" % i, headers=[("User-Agent", "x BB")], who="A", ts=now + i / 100)
        save(h, "n", who="B", ts=now + 60)
        r = check.run(h, g, [1, 6]); bad = " ".join(x["text"] for x in r["rows"] if x["level"] == "error")
        self.assertFalse(r["ready"]); self.assertIn("marker", bad); self.assertIn("5 requests", bad)


class Sessions(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.old = (instances.SHARED, instances.FOLDER)
        instances.SHARED = self.d.name; instances.FOLDER = os.path.join(self.d.name, "instances")

    def tearDown(self): instances.SHARED, instances.FOLDER = self.old; self.d.cleanup()

    def test_ports_are_fixed_and_apart(self):
        self.assertEqual((instances.slot(""), instances.slot("Acme"), instances.slot("Åsa två"), instances.slot("Acme")), (0, 1, 2, 1))
        ports = [b + 10 * s for s in range(10) for b in (9777, 9778, 9898, 9899)]; self.assertEqual(len(ports), len(set(ports)))

    def test_names_cannot_leave_the_folder(self):
        for bad in ("", "..", "../x", "a/b", "a\\b", "CON", "x" * 31, "a:b", " ."):
            with self.assertRaises(ValueError): instances.clean(bad)

    def test_a_copy_must_confirm_the_rules_itself(self):
        instances.prepare("K", {"active": None, "marker": "m", "rules_read": True, "paused": False}, [{"name": "A", "headers": [["Cookie", "a=1"]], "control": "", "program": "p:x"}])
        with open(os.path.join(instances.FOLDER, "K", "scope.json"), encoding="utf-8") as f: d = json.load(f)
        self.assertEqual((d["marker"], d["rules_read"]), ("m", False))
        h = History(os.path.join(instances.FOLDER, "K", "history.sqlite")); a = Accounts(h).all()[0]; h.close()
        self.assertEqual((a["name"], a["program"]), ("A", "p:x"))


if __name__ == "__main__":
    unittest.main()

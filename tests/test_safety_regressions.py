"""Safety faults that must not come back."""
import http.server, json, os, sqlite3, subprocess, sys, tempfile, threading, time, unittest
import _setup  # noqa: F401
from shrike.ab import runner, who
from shrike.chat import tools
from shrike.proxy import history as hist, scrub
from shrike.proxy.history import History, Writer
from shrike.repeater import parallel, sender
from shrike.scope.gate import Blocked, Gate
from shrike.scope.pace import Pacer
from shrike.workspace import export

S = "Zk9xQ2w7Lp4mT8vR"            # stands for a secret
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlMTIz"


def gate(**kw):
    g = Gate(); g.activate("p", "x", "X", "u", [("a.com", "web")]); g.update(dict({"rules_read": True, "rate": 100}, **kw)); return g


class Leaks(unittest.TestCase):
    BODY = ['{"password":"%s"}', '{"user":{"passwordConfirmation":"%s"}}', '{"password2":"%s"}', '{"tokens":["%s","b"]}', '{"recovery_codes": ["%s"]}', '{"validation_token":"%s"}',
            '{"otp_code":"%s"}', '{"sms_code":"%s"}', '{"verification_code":"%s"}', '{"auth":"%s"}', '{"refresh":"%s"}', '{"accessToken":"%s"}', '{"a":"{\\"token\\":\\"%s\\"}"}',
            '{"u":"https://x/?a=1\\u0026access_token=%s"}', '{"next":"https%%3A%%2F%%2Fx%%2F%%3Faccess_token%%3D%s%%26b%%3D1"}', 'user[password]=%s&a=1', 'user%%5Bpassword%%5D=%s', 'password_confirmation=%s', 'sig=%s&x=1',
            'SAMLResponse=%s', '<input type="hidden" name="csrf_token" value="%s">', '<input value=\'%s\' name="authenticity_token">', '<meta name="csrf-token" content="%s">',
            'var a={accessToken:"%s"};', "window.token = '%s';", '<Password>%s</Password>', '<wsse:Password Type="x">%s</wsse:Password>', '{"query":"mutation { login(email: \\"a\\", password: \\"%s\\") { id } }"}',
            'sent Bearer %s ok', 'https://user:%s@host/x', 'go to /reset-password/%s now', '--B\r\nContent-Disposition: form-data; name="access_token"\r\n\r\n%s\r\n--B--\r\n',
            '--B\r\nContent-Disposition: form-data; name="password"\r\n\r\n%s\r\n--B--\r\n', '{"token":"ab\\/%s"}', '{"password":"a\\"%s"}']
    HEAD = [("Location", "https://x/#access_token=%s"), ("Location", "/cb?code=%s"), ("Location", "/cb#id_token=" + JWT.replace("c2lnbmF0dXJlMTIz", "%s")), ("Referer", "https://x/?token=%s"), ("X-Access-Key", "%s"),
            ("X-User-Auth", "%s"), ("Auth", "%s"), ("X-Jwt", "%s"), ("Sec-WebSocket-Protocol", "jwt, %s"), ("X-Auth-Key", "%s"), ("Cookie", "%s"), ("Cookie", "a=b; x=%s"), ("Set-Cookie", "s=%s; Path=/")]

    def views(self, req=b"", resp=b"", headers=(), ws=None):
        h = History(":memory:")
        h.save("a", "proxy", "POST", "https", "a.com", 443, "/x", "HTTP/1.1", list(headers), req, status=200, resp_headers=[("Content-Type", "text/plain")] + list(headers), resp_body=resp)
        if ws: h.save_ws("a", True, True, ws)
        f = h.get(1); return h, (export.evidence_text("t", "p", [f]), tools.fmt_flow(f, 40000))

    def test_bodies(self):
        for shape in self.BODY:
            raw = (shape % S).encode()
            for kw in ({"req": raw}, {"resp": raw}, {"resp": b" " * 3000 + raw}):
                for t in self.views(**kw)[1]: self.assertNotIn(S, t, shape)

    def test_headers_and_websockets(self):
        for k, v in self.HEAD:
            for t in self.views(headers=[(k, v % S)])[1]: self.assertNotIn(S, t, k)
        for t in self.views(headers=[("X-Auth-Key", "lettersonly")])[1]: self.assertNotIn("lettersonly", t)
        self.assertNotIn(S, self.views(ws=("Bearer %s" % S).encode())[1][0])

    def test_what_must_stay_readable(self):
        keep = ['"max_tokens":4096', '"credential_id":"acct_1234567890ab"', '"token_type":"Bearer"', '"code":"ERR_INVALID_1234"', '"has_password":true', '"expires_in":3600', '"orderId":"ORD12345678901"',
                '"state":"CA"', '"email":"a@b.com"', '"password":null', '"sessionCount":"12"', '"reset_password_url":"/account/reset"', '"id":"3f2b8c1e-9d4a-4b6c-8e2f-1a2b3c4d5e6f"']
        body = ("{" + ",".join(keep) + "}").encode()
        for t in self.views(resp=body)[1]:
            for k in keep: self.assertIn(k, t)

    def test_other_outputs_to_the_assistant(self):
        h = History(":memory:"); h.close = lambda: None; g = gate()
        long = "".join(chr(97 + i % 26) + str(i % 10) for i in range(600))
        h.save("a", "proxy", "GET", "https", "a.com", 443, "/f?access_token=" + S, "HTTP/1.1", [], b"", status=200, resp_headers=[("Content-Type", "application/json")], resp_body=json.dumps({"access_token": long}).encode())
        h.save("b", "proxy", "GET", "https", "a.com", 443, "/g", "HTTP/1.1", [], b"", status=200, resp_headers=[("Content-Type", "application/json")], resp_body=b'{"token":"ab\\/' + S.encode() + b'"}')
        ctx = {"history_db": ":memory:", "gate": g, "open": lambda: h, "dom_view": lambda h, o: {"listeners": [], "events": [{"kind": "message", "origin": "x", "canary": 0, "detail": {"token": S}}], "pages": [{"page": "https://a.com/?access_token=" + S, "status": "", "note": ""}]}}
        tools.run("workspace_add", {"kind": "saved", "text": "x", "flow_id": 1}, ctx)
        for name, args in (("dom_log", {}), ("workspace_read", {}), ("history_search", {}), ("body_search", {"q": "access_token"}), ("flow_diff", {"a": 1, "b": 2})):
            t = tools.run(name, args, ctx); self.assertNotIn(S, t, name); self.assertNotIn(long[:30], t, name); self.assertNotIn(long[200:230], t, name)

    def test_speed(self):
        js = ('function a(b,c){return b.token===c?"x":{key:"v",password:d,url:"/a/b?c=1&d=2"}};' * 40000)[:3_000_000]
        from shrike.workspace.masking import Masker
        t = time.time(); Masker().clean(js); self.assertLess(time.time() - t, 12)
        for bad in ('"' * 200000, '\\"' * 100000, "<input " * 40000, "a=" * 100000, "name=\"" * 30000 + "form-data", '{"token":"' + "\\" * 100000, "\\" * 200000, '"value":"a",' * 20000, "%3Fa%3D" * 30000,
                    "a: " * 60000, '"\\u0061' * 30000, "4242 " * 40000, "- a\n" * 50000):
            t = time.time(); Masker().clean(bad); self.assertLess(time.time() - t, 6, bad[:10])


class Saving(unittest.TestCase):
    def put(self, h, req):
        h.save("u%d" % h.count(), "proxy", "POST", "https", "a.com", 443, "/l", "HTTP/1.1", [], req); return h.req_bytes(h.count())[0]

    def test_only_the_value_changes(self):
        h = History(":memory:")
        for raw, want in ((b'{"email":"me@x.com", "email":"victim@x.com","password":"x"}', b'{"email":"me@x.com", "email":"victim@x.com","password":"[masked]"}'),
                          (b'{"password":"x","bio":"\\ud83d"}', b'{"password":"[masked]","bio":"\\ud83d"}'), (b"a=1+2&password=%41&b", b"a=1+2&password=%5Bmasked%5D&b"), (b"[" * 200000, b"[" * 200000),
                          (b'--B\r\nContent-Disposition: form-data; name="password"\r\n\r\nhunter2\r\n--B--\r\n', b'--B\r\nContent-Disposition: form-data; name="password"\r\n\r\n[masked]\r\n--B--\r\n')):
            self.assertEqual(self.put(h, raw), want)

    def test_a_masking_fault_never_drops_the_exchange(self):
        h, old = History(":memory:"), scrub.mask_body
        scrub.mask_body = lambda *a: 1 / 0
        try: self.assertEqual(self.put(h, b"password=x"), b"[masked]")
        finally: scrub.mask_body = old
        h.save("odd", "proxy", "GET", "https", "a.com", 443, "/\udce4", "", [], b""); self.assertEqual(h.count(), 2)

    def test_tool_saves_wait_for_a_busy_database(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            p = os.path.join(d, "h"); a, done = History(p), []
            a.db.execute("BEGIN IMMEDIATE")
            def go():
                b = History(p, timeout=0.1); b.save("x", "repeater", "GET", "https", "a.com", 443, "/", "", [], b""); done.append(b.count()); b.close()
            t = threading.Thread(target=go); t.start(); time.sleep(1); self.assertEqual(done, []); a.db.commit(); t.join(10); self.assertEqual(done, [1]); a.close()

    def test_nothing_queued_is_lost_at_exit(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            p = os.path.join(d, "h"); w = Writer(p)
            for i in range(200): w.save("u%d" % i, "proxy", "GET", "https", "a.com", 443, "/", "", [], b"", resp_body=os.urandom(20000))
            self.assertTrue(w.flush(60)); h = History(p); self.assertEqual(h.count(), 200); h.close()


class Archive(unittest.TestCase):
    def test_a_running_destination_loses_nothing(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            src, dst = History(os.path.join(d, "s")), os.path.join(d, "d")
            for i in range(300): src.save("s%d" % i, "proxy", "GET", "https", "a.com", 443, "/%d" % i, "", [], b"", status=200, resp_body=b"x" * 2000, ts=1.0)
            def intrude(step="", done=0, total=0):
                if done == 100:
                    o = History(dst); o.db.execute("INSERT INTO flows(id,uid,host) VALUES(150,'own','z')"); o.db.commit(); o.close()
            with self.assertRaises(RuntimeError): scrub.move_to(src.db, dst, host="a.com", progress=intrude)
            o = History(dst); have = {r[0] for r in o.db.execute("SELECT uid FROM flows")} | {r[0] for r in src.db.execute("SELECT uid FROM flows")}
            self.assertEqual(have, {"s%d" % i for i in range(300)} | {"own"}); o.close(); src.close()

    def test_open_websockets_stay(self):
        h = History(":memory:"); h.save("w", "proxy", "GET", "wss", "a.com", 443, "/", "", [], b"", status=101, ts=1.0); h.save_ws("w", True, True, b"now")
        h.save("o", "proxy", "GET", "https", "a.com", 443, "/", "", [], b"", status=200, ts=1.0)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d: self.assertEqual(scrub.move_to(h.db, os.path.join(d, "x"), host="a.com")["moved"], 1)
        self.assertEqual([r["status"] for r in h.list({})], [101])

    def test_busy_is_counted(self):
        g = gate(); g.set_busy(True); g.set_busy(True); g.set_busy(False); self.assertFalse(g.permit_tool("a.com")[0]); g.set_busy(False); self.assertTrue(g.permit_tool("a.com")[0])


class Traffic(unittest.TestCase):
    def test_an_excluded_path_does_not_unscope_the_host(self):
        g = gate(exclude=["a.com/logout"], strict=True)
        self.assertTrue(g.in_scope("a.com")); self.assertFalse(g.connect_block("a.com")); self.assertTrue(g.permit_tool("a.com")[0])
        self.assertFalse(g.in_scope("a.com", "/logout")); self.assertTrue(g.browser_block("a.com", "/logout")); self.assertFalse(g.browser_block("a.com", "/x"))
        g.update({"passthrough": ["a.com"]}); self.assertEqual(g.passthrough, [])          # it would skip the path check

    def test_large_uploads_wait_for_the_checks(self):
        from shrike.proxy import service
        self.assertTrue(service.read_uploads_whole())
        from mitmproxy.proxy.layers.http import HttpStream
        with self.assertRaises(StopIteration) as e: next(HttpStream.check_body_size(None, True))      # requests: never streamed
        self.assertIs(e.exception.value, False)

    def test_strict_and_exceptions_without_a_web_scope(self):
        g = Gate(); g.activate("p", "app", "App", "u", [("com.x.app", "android")]); g.update({"exclude": ["no.com"]}); self.assertTrue(g.connect_block("no.com")); self.assertFalse(g.connect_block("cdn.com"))
        g.update({"strict": True}); self.assertTrue(g.connect_block("cdn.com"))

    def test_pause_stops_what_is_waiting(self):
        g, out = gate(rate=0.5), []
        def go():
            try: g.wait("a.com"); out.append("sent")
            except Blocked: out.append("stopped")
        T = [threading.Thread(target=go) for _ in range(5)]; [t.start() for t in T]; time.sleep(0.3); g.update({"paused": True}); [t.join(5) for t in T]
        self.assertEqual((out.count("sent"), out.count("stopped")), (1, 4))

    def test_a_burst_keeps_every_second_under_the_limit(self):
        p, sent = Pacer(), []
        for n in (1, 5, 1, 1, 3, 5):
            p.wait("k", 5, n); sent += [time.time()] * n
        self.assertLessEqual(max(sum(1 for b in sent if a <= b < a + 0.9) for a in sent), 5)
        self.assertEqual(parallel.limit(gate(rate=1)), 1)
        with self.assertRaises(Blocked): parallel.burst("https://a.com", "GET / HTTP/1.1\n\n", gate(rate=1), History(":memory:"), count=2)

    def test_an_unreadable_pace_file_holds_everything(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            f = os.path.join(d, "p"); p = Pacer(f); p.take("k", 100); db = sqlite3.connect(f, isolation_level=None); db.execute("BEGIN EXCLUSIVE"); got = []
            t = threading.Thread(target=lambda: got.append(p.wait("k", 100))); t.start(); time.sleep(2.6); self.assertEqual(got, []); db.execute("COMMIT"); t.join(5); self.assertEqual(got, [True]); db.close()

    def test_logins_stay_home(self):
        h = History(":memory:"); h.close = lambda: None; g = gate()
        h.program = lambda: "p:OLD"; h.save("o", "proxy", "GET", "https", "old.com", 443, "/", "HTTP/1.1", [("Cookie", "s=1")], b"")
        h.program = lambda: ""; h.save("n", "proxy", "GET", "https", "old.com", 443, "/", "HTTP/1.1", [("Cookie", "s=1")], b"")
        ctx = {"history_db": "", "gate": g, "open": lambda: h}
        for i in (1, 2):
            with self.assertRaises(ValueError): tools.run("repeater_send", {"target": "https://a.com", "raw": "GET / HTTP/1.1\nCookie: [dold]\n\n", "base_flow": i}, ctx)
        self.assertEqual(h.count(), 2)
        f = {"method": "GET", "path": "/", "scheme": "https", "host": "a.com", "port": 443, "req_headers": [("X-Api-Key", "OWNER"), ("Accept", "*/*")], "req_body": {"text": "", "binary": False}}
        self.assertNotIn("OWNER", runner.as_account(f, {"headers": [["Cookie", "b=1"]]}, {"cookie"})); self.assertNotIn("OWNER", runner.as_account(f, None, {"cookie"}))


class Verdicts(unittest.TestCase):
    def test_refusals(self):
        def f(status, text="", path="/doc/Ab3xK9"): return {"id": 1, "status": status, "error": "", "resp_len": len(text), "method": "GET", "path": path, "resp_body": {"text": text, "binary": False}}
        go = lambda src, test, ghost: runner._refusal(src, f(200, "x"), test, {"name": "A"}, {"name": "B"}, lambda w, fl: ghost(fl))
        self.assertTrue(runner.made_up_path("/doc/Ab3xK9")); self.assertEqual(runner.made_up_path("/api/v2/oauth2/me"), "")
        self.assertEqual(go(f(200, path="/me/profile"), f(404), None)[0], runner.UNSURE)
        echo = lambda fl: f(404, '{"error":"no doc %s","request_id":"zzz","ts":"2026-12-23T01:01:01Z"}' % fl["path"].split("/")[2])
        v, why, _ = go(f(200, path="/doc/Ab3xK9/edit"), f(404, '{"error":"no doc Ab3xK9","request_id":"aaa","ts":"2026-12-23T01:01:00Z"}'), echo)
        self.assertEqual(v, runner.HELD); self.assertIn("the same response", why)

    def test_a_token_outranks_a_leftover_cookie(self):
        known = [("A", [["Cookie", "remember_token=AAAAAAAA"]]), ("B", [["Authorization", "Bearer BBBB"]])]
        self.assertEqual(who.match([("Cookie", "remember_token=AAAAAAAA"), ("Authorization", "Bearer BBBB")], known), "B")
        two = [("A", [["Cookie", "session=AAAAAAAA"]]), ("B", [["Cookie", "sid=BBBBBBBB"]])]
        self.assertEqual(who.match([("Cookie", "session=AAAAAAAA; sid=BBBBBBBB")], two), "")


if __name__ == "__main__":
    unittest.main()

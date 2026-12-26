import asyncio, os, sys, unittest
import _setup  # noqa: F401
from shrike.proxy.history import History, SHOW_BODY
from shrike.proxy.recorder import Recorder
from shrike.scope.gate import Gate


class Headers:
    def __init__(self, pairs): self.fields = tuple((k.encode(), v.encode()) for k, v in pairs)
    def get(self, k, d=""): return next((v.decode() for n, v in self.fields if n.decode().lower() == k.lower()), d)
    def items(self, multi=False): return [(k.decode(), v.decode()) for k, v in self.fields]
    def __setitem__(self, k, v): self.fields = tuple(f for f in self.fields if f[0].decode().lower() != k.lower()) + ((k.encode(), v.encode()),)


class Msg:
    def __init__(self, headers, body=b"", **kw):
        self.headers, self._b = Headers(headers), body
        self.__dict__.update(kw)
    def get_content(self, strict=True): return self._b


class Flow:
    def __init__(self, uid, path="/", status=200, body=b"ok", ctype="text/html; charset=utf-8", host="app.example.com"):
        self.id, self.error, self.websocket, self.metadata = uid, None, None, {}
        self.request = Msg([("Host", host), ("User-Agent", "Chrome")], b"", method="GET", scheme="https", pretty_host=host, host=host, authority="",
                           port=443, path=path, http_version="HTTP/2.0", timestamp_start=1000.0)
        self.response = Msg([("Content-Type", ctype), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")], body,
                            status_code=status, timestamp_end=1000.25)


class WsMsg:
    def __init__(self, c, fc, text=True): self.content, self.from_client, self.is_text, self.timestamp = c, fc, text, 5.0
class Ws:
    def __init__(self): self.messages = []


class _Sync:
    """The Recorder's request/response hooks are coroutines; the tests call them one at a time."""
    def __init__(self, rec): self._r = rec
    def __getattr__(self, name):
        fn = getattr(self._r, name)
        if asyncio.iscoroutinefunction(fn):
            return lambda *a, **k: asyncio.run(fn(*a, **k))
        return fn


class ProxyTest(unittest.TestCase):
    def setUp(self):
        self.h = History(":memory:")
        self.r = _Sync(Recorder(self.h, "shrike-marker/1"))

    def test_record_and_read(self):
        f = Flow("u1", "/api/users?id=7", body=b'{"secret":"PRIV-A"}', ctype="application/json")
        self.r.request(f)
        self.assertEqual(f.request.headers.get("User-Agent"), "Chrome shrike-marker/1")
        self.r.request(f)                                    # marker is not added twice
        self.assertEqual(f.request.headers.get("User-Agent").count("shrike-marker"), 1)
        self.r.response(f)
        self.r.response(f)                                   # same exchange again -> still one row
        self.assertEqual(self.h.count(), 1)
        row = self.h.list({})[0]
        self.assertEqual((row["method"], row["host"], row["status"], row["mime"]), ("GET", "app.example.com", 200, "application/json"))
        self.assertAlmostEqual(row["duration"], 0.25)
        d = self.h.get(row["id"])
        self.assertEqual(d["resp_body"]["text"], '{"secret":"PRIV-A"}')
        self.assertEqual([v for k, v in d["resp_headers"] if k == "Set-Cookie"], ["a=1", "b=2"])  # repeated headers kept

    def test_filters_and_search(self):
        self.r.response(Flow("a", "/login", 200))
        self.r.response(Flow("b", "/admin", 403, body=b"denied NEEDLE here"))
        self.r.response(Flow("c", "/x", 500, host="other.example.org"))
        ids = lambda q: [r["path"] for r in self.h.list(q)]
        self.assertEqual(ids({}), ["/x", "/admin", "/login"])            # newest first
        self.assertEqual(ids({"status": "4"}), ["/admin"])
        self.assertEqual(ids({"host": "other.example.org"}), ["/x"])
        self.assertEqual(ids({"q": "adm"}), ["/admin"])
        self.assertEqual(ids({"q": "NEEDLE"}), [])
        self.assertEqual(ids({"q": "NEEDLE", "deep": "1"}), ["/admin"])
        self.assertEqual(ids({"q": "%"}), [])                              # wildcard is taken literally
        first = self.h.list({})[-1]["id"]
        self.assertEqual(ids({"after": str(first)}), ["/x", "/admin"])
        self.assertEqual(self.h.hosts()[0], "app.example.com")

    def test_error_binary_and_big(self):
        f = Flow("e"); f.response = None
        class E: msg = "connection reset"
        f.error = E()
        self.r.error(f)
        d = self.h.get(self.h.list({})[0]["id"])
        self.assertEqual((d["status"], d["error"]), (None, "connection reset"))
        self.r.response(Flow("bin", body=b"\x89PNG\x00\x00data", ctype="image/png"))
        self.assertTrue(self.h.get(self.h.list({})[0]["id"])["resp_body"]["binary"])
        self.r.response(Flow("big", body=b"a" * (SHOW_BODY + 10)))
        b = self.h.get(self.h.list({})[0]["id"])["resp_body"]
        self.assertTrue(b["cut"]); self.assertEqual(b["len"], SHOW_BODY + 10); self.assertEqual(len(b["text"]), SHOW_BODY)

    def test_streamed_body_is_not_stored(self):
        f = Flow("s", "/big.zip", body=b"should never be read", ctype="application/zip")
        f.response.stream = True
        f.response.headers = Headers([("Content-Type", "application/zip"), ("Content-Length", "734003200")])
        self.r.response(f)
        b = self.h.get(self.h.list({})[0]["id"])["resp_body"]
        self.assertEqual((b["text"], b["skipped"], b["len"]), ("", True, 734003200))
        self.assertEqual(self.h.list({})[0]["resp_len"], 734003200)

    def test_gate_decides_what_is_stored_and_marker(self):
        from shrike.scope.gate import Gate
        g = Gate(); r = _Sync(Recorder(self.h, "cfg-marker", g))
        r.response(Flow("n1", host="anything.org"))                    # no scope yet: stored
        g.activate("p", "x", "X", "u", [("app.example.com", "web")]); g.update({"marker": "prog-marker"})
        r.response(Flow("in1")); r.response(Flow("out1", host="cdn.other.net"))
        self.assertEqual(sorted(x["host"] for x in self.h.list({})), ["anything.org", "app.example.com"])
        out = self.h.list_outside()                                    # outside scope: only where it went
        self.assertEqual([(o["method"], o["host"], o["path"], o["status"]) for o in out], [("GET", "cdn.other.net", "/", 200)])
        f = Flow("m"); r.request(f)
        self.assertEqual(f.request.headers.get("User-Agent"), "Chrome prog-marker")   # the program's marker wins

    def test_outside_log_keeps_no_query_and_is_capped(self):
        from shrike.proxy import history
        self.h.save_outside("GET", "https", "ads.example.net", "/pixel?user=me@example.com&token=SECRET", 204, 5.0)
        o = self.h.list_outside()[0]
        self.assertEqual(o["path"], "/pixel")
        self.assertNotIn("SECRET", repr(o))
        old = history.OUTSIDE_KEEP; history.OUTSIDE_KEEP = 3
        try:
            for i in range(6): self.h.save_outside("GET", "https", "h%d.net" % i, "/", 200)
        finally:
            history.OUTSIDE_KEEP = old
        self.assertEqual([x["host"] for x in self.h.list_outside()], ["h5.net", "h4.net", "h3.net"])

    def test_passwords_and_cards_are_masked_when_saved(self):
        from shrike.proxy import history
        def body(uid, raw):
            self.h.save(uid, "proxy", "POST", "https", "app.example.com", 443, "/login", "HTTP/2.0", [["Cookie", "sid=KEEP"]], raw)
            return self.h.get(self.h.id_of(uid))
        d = body("m1", b'{"email":"a@example.com","password":"hunter2","card":{"number":"4111","cvc":"123"},"csrf_token":"T1"}')
        t = d["req_body"]["text"]
        self.assertNotIn("hunter2", t); self.assertNotIn("123", t)
        self.assertIn("T1", t); self.assertIn("a@example.com", t)            # tokens stay: Repeater and A/B replay them
        self.assertIn(["Cookie", "sid=KEEP"], [list(h) for h in d["req_headers"]])
        t = body("m2", b"user=a&password=hunter2&card_number=4111111111111111&cvv=999&session=S1")["req_body"]["text"]
        self.assertNotIn("hunter2", t); self.assertNotIn("4111111111111111", t); self.assertNotIn("999", t); self.assertIn("S1", t)
        history.MASK_LOGINS = False
        try:
            self.assertIn("hunter2", body("m3", b"password=hunter2")["req_body"]["text"])
        finally:
            history.MASK_LOGINS = True

    def test_websocket(self):
        f = Flow("w", "/socket", 101); f.websocket = Ws()
        self.r.response(f)
        for c, fc, t in ((b'{"hi":1}', True, True), (b"\x00\x01", False, False)):
            f.websocket.messages.append(WsMsg(c, fc, t)); self.r.websocket_message(f)
        d = self.h.get(self.h.list({})[0]["id"])
        self.assertEqual(d["ws_count"], 2)
        self.assertEqual([(m["from_client"], m["text"], m["binary"]) for m in d["ws"]], [(1, '{"hi":1}', False), (0, "", True)])

    def test_an_open_websocket_stops_when_you_pause(self):
        from mitmproxy.websocket import WebSocketMessage
        g = Gate(); g.update({"include": ["*.example.com"]}); r = Recorder(self.h, gate=g)
        f = Flow("w2", "/socket", 101); f.websocket = Ws(); _Sync(r).response(f)
        def say(from_client):
            m = WebSocketMessage(1, from_client, b"x", 5.0); f.websocket.messages.append(m); r.websocket_message(f); return m.dropped
        self.assertEqual((say(True), say(False)), (False, False))
        g.update({"paused": True}); self.assertEqual((say(True), say(False)), (True, False))
        g.update({"paused": False, "exclude": ["app.example.com"]}); self.assertTrue(say(True))
        self.assertEqual(self.h.get(self.h.list({})[0]["id"])["ws_count"], 3)          # what was stopped is not recorded as sent

    def test_strict_mode_also_after_a_rule(self):
        g = Gate(); g.update({"include": ["https://app.example.com/ok"], "strict": True})
        class R:
            def apply(self, msg, side, host, req): req.path = "/other"; return [1]
        f = Flow("r9", "/ok/x", None); f.response = None; _Sync(Recorder(self.h, gate=g, rules=R())).request(f)
        self.assertEqual(f.response.status_code, 403)

    def test_spki_and_browser_args(self):
        from shrike.proxy import service
        self.assertIn("--proxy-server=http://127.0.0.1:9778", service.browser_args("chrome.exe", "HASH"))
        self.assertIn("--ignore-certificate-errors-spki-list=HASH", service.browser_args("chrome.exe", "HASH"))


if __name__ == "__main__":
    unittest.main()

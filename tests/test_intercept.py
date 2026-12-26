import asyncio, json, os, sys, tempfile, threading, time, unittest
import _setup  # noqa: F401
from shrike.proxy import intercept as icpt
from shrike.scope.gate import Gate


class Req:
    def __init__(self, method="POST", path="/api/pay", host="app.example.com", body=b'{"a":1}'):
        self.method, self.path, self.pretty_host, self.http_version = method, path, host, "HTTP/1.1"
        self.content = body
        pairs = [("Host", host), ("Content-Type", "application/json")]
        self.headers = type("H", (), {"items": lambda s, multi=False: list(pairs), "get": lambda s, k, d=None: d})()
    raw_content = property(lambda self: self.content)


class Flow:
    def __init__(self, **kw): self.request, self.response, self.metadata = Req(**kw), None, {}


def gate():
    g = Gate(); g.activate("p", "x", "X", "u", [("app.example.com", "web")]); return g


class InterceptTest(unittest.TestCase):
    def test_settings_are_cleaned_and_never_start_on(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "intercept.json")
            i = icpt.Intercept(p)
            out = i.save({"on": True, "methods": "post, put;<x>", "path": "  /api ", "timeout": 5, "responses": 1})
            self.assertEqual((out["on"], out["methods"], out["path"], out["timeout"], out["responses"]), (True, "POST", "/api", 10, True))
            self.assertEqual(i.save({"timeout": 99999})["timeout"], 900)
            with self.assertRaises(ValueError): i.save({"timeout": "soon"})
            again = icpt.Intercept(p).settings()
            self.assertFalse(again["on"]); self.assertEqual(again["methods"], "POST")   # filters kept, holding is not

    def test_wants_only_in_scope_and_matching(self):
        i, g = icpt.Intercept(), gate()
        self.assertFalse(i.wants(Flow(), g, "request"))                       # off
        i.save({"on": True})
        self.assertTrue(i.wants(Flow(), g, "request"))
        self.assertFalse(i.wants(Flow(host="cdn.other.net"), g, "request"))   # outside scope is never held
        self.assertFalse(i.wants(Flow(), Gate(), "request"))                  # no scope chosen
        self.assertFalse(i.wants(Flow(), g, "response"))                      # responses only when asked
        i.save({"responses": True}); self.assertTrue(i.wants(Flow(), g, "response"))
        i.save({"methods": "PUT"}); self.assertFalse(i.wants(Flow(), g, "request"))
        i.save({"methods": "", "path": "/ADMIN"})
        self.assertFalse(i.wants(Flow(), g, "request")); self.assertTrue(i.wants(Flow(path="/x/admin/1"), g, "request"))
        g.update({"paused": True}) if "paused" in g.d else None
        if g.paused: self.assertFalse(i.wants(Flow(path="/x/admin/1"), g, "request"))

    def _held(self, i, act):
        """Holds one request on a loop of its own and lets act(item) answer it from this thread."""
        res = {}
        def run(): res["out"] = asyncio.run(i.hold(Flow(), "request"))
        t = threading.Thread(target=run); t.start()
        for _ in range(200):
            if i.list(): break
            time.sleep(0.01)
        items = i.list()
        self.assertEqual(len(items), 1)
        act(items[0]); t.join(5)
        self.assertFalse(t.is_alive())
        return res["out"], items[0]

    def test_hold_then_send_edit_drop(self):
        i = icpt.Intercept(); i.save({"on": True})
        out, item = self._held(i, lambda it: i.decide(it["id"], "forward", it["raw"]))
        self.assertEqual(out, ("forward", None))                               # same text back = unchanged
        self.assertEqual((item["method"], item["host"], item["path"], item["editable"]), ("POST", "app.example.com", "/api/pay", True))
        self.assertNotIn("_fut", item)
        edited = item["raw"].replace('{"a":1}', '{"a":2}')
        self.assertEqual(self._held(i, lambda it: i.decide(it["id"], "forward", edited))[0], ("forward", edited))
        self.assertEqual(self._held(i, lambda it: i.decide(it["id"], "drop"))[0], ("drop", None))
        self.assertEqual(i.list(), [])
        with self.assertRaises(KeyError): i.decide(item["id"], "forward")

    def test_bad_edit_is_refused_while_it_still_waits(self):
        i = icpt.Intercept(); i.save({"on": True})
        def act(it):
            with self.assertRaises(ValueError): i.decide(it["id"], "forward", it["raw"].replace("/api/pay", "https://evil.example/x"))
            with self.assertRaises(ValueError): i.decide(it["id"], "explode")
            self.assertEqual(len(i.list()), 1)                                 # still waiting
            i.save({"on": False})                                              # switching off lets it go
        self.assertEqual(self._held(i, act)[0], ("forward", None))

    def test_timeout_sends_unchanged(self):
        i = icpt.Intercept(); i.save({"on": True}); i.d["timeout"] = 0.05
        self.assertEqual(asyncio.run(i.hold(Flow(), "request")), ("forward", None))
        self.assertEqual(i.list(), [])

    def test_check(self):
        icpt.check("GET /a HTTP/1.1\nHost: x\n\n", "request")
        icpt.check("HTTP/1.1 200 OK\nContent-Type: text/plain\n\nhi", "response")
        with self.assertRaises(ValueError): icpt.check("not a status line\n\n", "response")


if __name__ == "__main__":
    unittest.main()

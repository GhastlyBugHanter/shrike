import os, sys, tempfile, time, unittest
import _setup  # noqa: F401
from shrike.scope.gate import Gate, parse_target


class ScopeTest(unittest.TestCase):
    def test_parse_target(self):
        ok = {"https://app.x.com": "app.x.com", "*.x.com": "*.x.com", "HTTPS://Api.X.com:8443/v2/users?a=1": "api.x.com",
              "<your-account>.1password.com": "*.1password.com", "x.com/path": "x.com", "*tidalhi.fi": "*tidalhi.fi",
              "https://*.x.co.uk/": "*.x.co.uk", "user@mail.x.com": "mail.x.com"}
        for t, want in ok.items():
            self.assertEqual(parse_target(t), want, t)
        for t in ["", "*", "*.*", "All our mobile apps", "192.168.1.1", "localhost", "x", "https://"]:
            self.assertIsNone(parse_target(t), t)
        self.assertIsNone(parse_target("com.tallbit.app", "GOOGLE_PLAY_APP_ID"))
        self.assertEqual(parse_target("https://m.x.com", "mobile-application"), "m.x.com")

    def gate(self):
        g = Gate()
        g.activate("yeswehack", "p", "P", "u", [("https://app.x.com", "web"), ("*.api.x.com", "api"), ("com.x.app", "ios")])
        return g

    def test_matching(self):
        g = self.gate()
        yes = ["app.x.com", "APP.X.COM", "v2.api.x.com", "a.b.api.x.com"]
        no = ["x.com", "api.x.com", "evilapp.x.com", "app.x.com.evil.org", "notapi.x.com", "com.x.app", ""]
        for h in yes: self.assertTrue(g.in_scope(h), h)
        for h in no: self.assertFalse(g.in_scope(h), h)
        g.update({"include": ["extra.y.org", "nonsense!"], "exclude": ["v2.api.x.com"]})
        self.assertTrue(g.in_scope("extra.y.org"))
        self.assertFalse(g.in_scope("v2.api.x.com"))        # an exclusion beats a scope row
        self.assertEqual(g.view()["bad_include"], ["nonsense!"])
        self.assertIn("Not used", g.view()["rows"][2]["means"])

    def test_record_and_tools(self):
        g = Gate()
        self.assertTrue(g.record("anything.org"))            # no scope chosen yet: the proxy saves everything
        self.assertFalse(g.permit_tool("anything.org")[0])   # ...but tools may not send anywhere
        g = self.gate()
        self.assertTrue(g.record("app.x.com")); self.assertFalse(g.record("cdn.other.net"))
        self.assertIn("rules", g.permit_tool("app.x.com")[1])
        g.update({"rules_read": True})
        self.assertEqual(g.permit_tool("app.x.com"), (True, ""))
        self.assertIn("out of scope", g.permit_tool("cdn.other.net")[1])
        g.update({"paused": True})
        self.assertIn("paused", g.permit_tool("app.x.com")[1])
        g.update({"paused": False})
        g.activate("h1", "q", "Q", "u", [("q.com", "URL")])   # a new program needs its own rules read
        self.assertFalse(g.permit_tool("q.com")[0])

    def test_rows_limited_to_a_path(self):
        from shrike.scope.gate import parse_path
        for t, want in {"https://x.com/docs": "/docs", "https://x.com/docs/": "/docs", "x.com/api/*": "/api", "https://x.com/": "",
                        "https://x.com": "", "*.x.com": "", "x.com": "", "https://x.com/a/b?c=1": "/a/b", "All our apps / sites": ""}.items():
            self.assertEqual(parse_path(t), want, t)
        g = Gate(); g.activate("b", "l", "L", "u", [("https://x.com/docs", "website"), ("app.x.com", "website")])
        self.assertIn("only under /docs", g.view()["rows"][0]["means"])
        self.assertTrue(g.in_scope("x.com"))                               # asked about the host alone
        for path, want in {"/docs": True, "/docs/": True, "/docs/sdk?x=1": True, "/docs?x=1": True, "/": False,
                           "/persona/x": False, "/docsX": False, "/api/docs": False}.items():
            self.assertEqual(g.in_scope("x.com", path), want, path)
            self.assertEqual(g.record("x.com", path), want, path)
        self.assertTrue(g.in_scope("app.x.com", "/anything"))
        g.update({"rules_read": True})
        self.assertIn("path", g.permit_tool("x.com", "/pricing")[1])
        self.assertTrue(g.permit_tool("x.com", "/docs/a")[0])
        self.assertFalse(g.explain("https://x.com/pricing")["in_scope"]); self.assertTrue(g.explain("https://x.com/docs/a")["in_scope"])
        g.update({"exclude": ["x.com/docs/private"]})
        self.assertFalse(g.in_scope("x.com", "/docs/private/1")); self.assertTrue(g.in_scope("x.com", "/docs/public"))

    def test_explain(self):
        g = self.gate()
        self.assertTrue(g.explain("https://app.x.com/login")["in_scope"])
        self.assertFalse(g.explain("https://x.com")["in_scope"])
        self.assertEqual(g.explain("not a host")["host"], "")

    def test_pace(self):
        g = self.gate(); g.update({"rate": 20})
        t = time.monotonic()
        for _ in range(5): g.wait("app.x.com")
        self.assertGreaterEqual(time.monotonic() - t, 0.19)   # 4 gaps of 50 ms
        g.update({"rate": "abc"}); self.assertEqual(g.d["rate"], 20.0)

    def test_persist(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "scope.json")
            g = Gate(p); g.activate("a", "b", "N", "u", [("*.z.com", "")]); g.update({"marker": "m/1", "rules_read": True})
            g2 = Gate(p)
            self.assertTrue(g2.in_scope("q.z.com")); self.assertEqual(g2.marker, "m/1"); self.assertTrue(g2.d["rules_read"])


if __name__ == "__main__":
    unittest.main()

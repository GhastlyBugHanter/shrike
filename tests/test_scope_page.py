"""Saving on the Scope page must never confirm the rules for a program that was switched in behind it."""
import http.client
import json
import threading
import unittest

import _setup  # noqa: F401
from shrike import app
from shrike.radar import brief


class SavePage(unittest.TestCase):
    def setUp(self):
        self.srv = app.Server(("127.0.0.1", 0), app.Handler)
        app.Handler.cfg = app.Handler.cfg or {}
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        app.proxy.GATE.activate("hackerone", "one", "One", "https://x", [("a.example.com", "url")])

    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close(); app.proxy.GATE.clear()

    def call(self, method, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=10)
        c.request(method, "/api/scope", json.dumps(body) if body is not None else None, {"X-Shrike": "1", "X-Shrike-Key": app.access.WINDOW[0], "Host": "127.0.0.1:%d" % self.srv.server_port})
        r = c.getresponse(); d = json.loads(r.read()); c.close()
        return r.status, d

    def test_switched_program_is_refused(self):
        seen = self.call("GET")[1]["program"]
        app.proxy.GATE.activate("hackerone", "two", "Two", "https://y", [("b.example.com", "url")])
        status, d = self.call("POST", {"program": seen, "rules_read": True, "rate": 50, "include": ["c.example.com"]})
        self.assertEqual(status, 409); self.assertIn("Nothing was saved", d["error"])
        self.assertFalse(app.proxy.GATE.d["rules_read"]); self.assertEqual(app.proxy.GATE.d["include"], [])
        status, d = self.call("POST", {"program": self.call("GET")[1]["program"], "rules_read": True})
        self.assertEqual(status, 200); self.assertTrue(d["rules_read"])


class Search(unittest.TestCase):
    def test_name_comes_before_target(self):
        from shrike.radar.sources import Program
        from shrike.radar.store import Store
        st = Store(":memory:")
        st.upsert_program("x", Program("acme", "Acme", "https://a", True, True))
        st.upsert_program("x", Program("other", "Other", "https://o", True, True)); st.add_scopes("x", "other", [("github.com/acme/tool", "url")])
        self.assertEqual([r["name"] for r in app.programs(st, {"q": "acme"})["rows"]], ["Acme", "Other"])
        self.assertEqual(app.programs(st, {"q": ""})["total"], 2)


class OldBriefs(unittest.TestCase):
    def test_old_headings_are_not_a_change(self):
        self.assertEqual([brief._english(x) for x in ("[Beskrivning]", "[Scope] Web (utanför scope) P1 $1-2", "[Scope] Web (i scope)", "text (i scope)")],
                         ["[Description]", "[Scope] Web (out of scope) P1 $1-2", "[Scope] Web (in scope)", "text (i scope)"])


if __name__ == "__main__":
    unittest.main()

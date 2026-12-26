"""Older histories and notes must keep working, and keep their secrets."""
import os
import tempfile
import unittest

import _setup  # noqa: F401
from shrike.chat import mcp_server, tools
from shrike.insight import coverage, passive
from shrike.proxy import scrub
from shrike.proxy.history import History
from shrike.repeater import sender
from shrike.scope.gate import Gate
from shrike.workspace import masking


class OldWords(unittest.TestCase):
    def gate(self, d):
        g = Gate(os.path.join(d, "s.json")); g.activate("x", "p", "P", "https://p", [("api.x.com", "url")]); g.update({"rules_read": True})
        return g

    def test_a_masked_password_is_never_sent(self):
        with tempfile.TemporaryDirectory() as d:
            for word in scrub.MASKS:
                with self.assertRaises(ValueError): sender.prepare("https://api.x.com", "POST /l HTTP/1.1\n\npassword=" + word, self.gate(d))

    def test_masking_twice_changes_nothing(self):
        for word in scrub.MASKS:
            body = ('{"password":"%s"}' % word).encode(); self.assertEqual(scrub.mask_body(body), (body, False))
            self.assertEqual(masking.Masker().header("Cookie", "a=" + word), "a=" + word)

    def test_assistant_labels(self):
        self.assertEqual(tools._today("Cookie: [dold]\n\na=[dold:0123456789]"), "Cookie: [hidden]\n\na=[hidden:0123456789]")
        base = {"id": 1, "path": "/", "req_headers": [("Cookie", "s=1234567890")], "resp_headers": [], "req_body": {"text": "", "binary": False, "len": 0}, "resp_body": {"text": "", "binary": False, "len": 0}}
        for word in ("[dold]", "[hidden]"):
            self.assertIn("Cookie: s=1234567890", tools._unmask("GET / HTTP/1.1\nCookie: %s\n\n" % word, base))
            with self.assertRaises(ValueError): tools._unmask("GET / HTTP/1.1\nCookie: %s\n\n" % word, None)

    def test_stored_tool_names_are_shown_in_english(self):
        self.assertEqual([tools.shown(x) for x in ("", None, "A")], ["unknown", "unknown", "A"])
        h = History(":memory:")
        for n, (tool, who) in enumerate((("proxy-ändrad", "ingen inloggning"), ("proxy-edited", "no login"), ("chatt", "A"))):
            h.save("u%d" % n, tool, "GET", "https", "a.example.com", 443, "/", "HTTP/1.1", [], b"", who=who)
        self.assertEqual({(r["tool"], r["who"]) for r in h.list({"who": "no login"})}, {("proxy-edited", "no login")})
        self.assertEqual([len(h.list({"tool": t})) for t in ("proxy-edited", "assistant")], [2, 1])
        self.assertEqual((h.get(1)["tool"], h.get(3)["tool"], h.senders()), ("proxy-edited", "assistant", ["A", "no login"]))
        self.assertEqual(h.db.execute("SELECT tool FROM flows WHERE id=1").fetchone()[0], "proxy-ändrad")      # what was recorded stays as it was

    def test_main_session_by_its_old_name(self):
        real = mcp_server.sessions; mcp_server.sessions = lambda: [{"session": "main", "port": 9777, "running": True, "program": "P"}, {"session": "two", "port": 9787, "running": True, "program": "Q"}]
        try:
            self.assertEqual(mcp_server.base_url("huvud"), mcp_server.base_url("main")); self.assertTrue(mcp_server.base_url("")[1])
        finally: mcp_server.sessions = real

    def test_old_observations_are_replaced(self):
        h = History(":memory:"); p = passive.Passive(h); p._meta()
        h.db.execute("UPDATE passive_meta SET value='2' WHERE key='version'"); h.db.execute("INSERT INTO observations(rule,level,host,place,detail,flow_id) VALUES('Saknar HSTS','info','a','b','c',1)")
        p.scan(); self.assertEqual(p.list(), [])


class Coverage(unittest.TestCase):
    def test_new_file_can_be_read_back(self):
        with tempfile.TemporaryDirectory() as d:
            old, coverage.FOLDER, was, coverage.CHOICES = coverage.FOLDER, os.path.join(d, "targets"), coverage.CHOICES, os.path.join(d, "c.json")
            try:
                name = coverage.create("x:p", "Acme / Shop"); self.assertEqual(name, "acme-shop.md")
                v = coverage.view("x:p", "Acme / Shop"); self.assertEqual((v["file"], v["left"], len(v["matrix"])), (name, len(coverage.CLASSES), len(coverage.CLASSES)))
                with self.assertRaises(ValueError): coverage.create("x:p", "Acme / Shop")          # never writes over your notes
            finally: coverage.FOLDER, coverage.CHOICES = old, was


if __name__ == "__main__":
    unittest.main()

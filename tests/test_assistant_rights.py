"""What an assistant may change on their own."""
import os, sys, tempfile, unittest
import _setup  # noqa: F401
from shrike.chat import tools
from shrike.scope.gate import Gate

PAGE = ["Do not use automated scanners against production.", "Testing is limited to accounts that you own."]
RULES = "Inga skannrar, inga DoS-tester, egna testkonton, markör BB-me och högst 3 anrop per sekund."


def fresh(path=None):
    g = Gate(path)
    g.activate("bugcrowd", "t", "Testmål", "https://x", [("app.example.com", "website"), ("*.api.example.com", "website"), ("b.example.com", "website"), ("a.example.com", "website")])
    return g


class Rights(unittest.TestCase):
    def ctx(self, g):
        def activate(platform, pid):
            if pid != "o": return False
            g.update({"paused": True}); g.activate(platform, pid, "Annat", "https://o", [("other.example", "website")]); return True
        return {"brief": lambda a: PAGE, "gate": g, "open": lambda: type("H", (), {"close": lambda s: None})(), "activate": activate,
                "programs": lambda q: {"rows": [{"platform": "bugcrowd", "pid": "o", "name": "Annat", "scopes": 1, "bounty": 1, "url": "https://o"}]}}

    def test_defaults(self):
        self.assertEqual(fresh().d["ai"], {"scope": True, "rules": True, "rate": False, "resume": False})

    def test_scope_yes_and_everything_is_written_down(self):
        g = fresh(); g.update({"include": ["mine.example.com"]})
        g.ai_change({"exclude": ["app.example.com/admin"], "marker": "BB-me", "why": "programsidan"})
        self.assertTrue(g.in_scope("v2.api.example.com") and g.in_scope("mine.example.com")); self.assertFalse(g.in_scope("app.example.com", "/admin/x"))
        self.assertEqual(g.marker, "BB-me"); self.assertIn("app.example.com/admin", g.view()["ai_log"][-1]["text"]); self.assertIn("programsidan", g.view()["ai_log"][-1]["text"])
        g.ai_change({"remove": ["mine.example.com"]}); self.assertFalse(g.in_scope("mine.example.com"))

    def test_faster_no_slower_yes(self):
        g = fresh()
        with self.assertRaises(ValueError): g.ai_change({"rate": 6, "add": ["b.example.com"]})
        self.assertEqual((g.d["rate"], g.d["include"]), (5.0, []))           # nothing half done
        g.ai_change({"rate": 2}); self.assertEqual(g.d["rate"], 2)
        with self.assertRaises(ValueError): g.ai_change({"rate": 5})
        for bad in ("nan", "inf", "x", 0, -1):
            with self.assertRaises(ValueError): g.ai_change({"rate": bad})
        g.update({"ai": {"rate": True}}); g.ai_change({"rate": 5}); self.assertEqual(g.d["rate"], 5)

    def test_never(self):
        g = fresh(); g.update({"strict": True, "exclude": ["never.example.com"], "include": ["a.example.com"]})
        for bad in ({"strict": False}, {"remove": ["never.example.com"]}, {"remove": ["app.example.com"]}, {"add": ["*.com"]}, {"add": ["*.co.uk"]}, {"add": ["*shop.se"]},
                    {"add": ["*"]}, {"allow": ["*.com"]}, {"add": ["b.example.com", "nonsense"]}):
            with self.assertRaises(ValueError, msg=str(bad)): g.ai_change(bad)
        self.assertEqual(g.d["include"], ["a.example.com"])
        g.ai_change({"passthrough": ["app.example.com"], "pace_per": "host", "paused": False, "ai": {"rate": True}})
        self.assertEqual((g.d["passthrough"], g.d["pace_per"], g.d["ai"]["rate"]), ([], "program", False))

    def test_rules(self):
        g = fresh()
        with self.assertRaises(ValueError): g.ai_rules("ok")
        self.assertFalse(g.d["rules_read"])
        g.ai_rules(RULES, 3, PAGE, PAGE); self.assertTrue(g.permit_tool("app.example.com")[0]); self.assertEqual(g.d["rate"], 3); self.assertIn("Inga skannrar", g.view()["rules_by"]["summary"])
        g.ai_rules(RULES, 50, PAGE, PAGE); self.assertEqual(g.d["rate"], 3)              # confirming never makes it faster
        fresh_again = g; fresh_again.activate("bugcrowd", "t", "Testmål", "https://x", []); self.assertIsNone(g.d["rules_by"]); self.assertFalse(g.d["rules_read"])
        g.update({"ai": {"rules": False}, "include": ["a.example.com"]})
        with self.assertRaises(ValueError): g.ai_rules(RULES)

    def test_tools(self):
        g = fresh(); c = self.ctx(g)
        self.assertIn('"pid":"o"', tools.run("program_search", {"q": "ann"}, c))
        self.assertIn("other.example", tools.run("program_select", {"platform": "bugcrowd", "pid": "o"}, c)); self.assertTrue(g.paused)
        with self.assertRaises(ValueError): tools.run("resume", {}, c)
        self.assertTrue(g.paused)
        tools.run("rules_confirm", {"summary": RULES, "max_per_second": 3, "quotes": PAGE}, c); self.assertTrue(g.paused)       # the rules do not release the pause
        g.update({"ai": {"resume": True, "scope": False}}); tools.run("resume", {}, c); self.assertFalse(g.paused)
        for name, args in (("program_select", {"platform": "bugcrowd", "pid": "o"}), ("scope_change", {"add": ["a.example.com"], "why": "x"})):
            with self.assertRaises(ValueError): tools.run(name, args, c)
        with self.assertRaises(ValueError): tools.run("scope_change", {"rate": 9, "why": "x"}, c)
        self.assertIn('"assistant_may"', tools.run("status", {}, c))

    def test_kept_on_disk_and_odd_files(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "scope.json"); g = fresh(p); g.update({"ai": {"scope": False}}); self.assertFalse(Gate(p).d["ai"]["scope"])
            open(p, "w").write('{"ai": {"rate": "ja", "x": true}, "rate": 2}'); g = Gate(p)      # only a real yes counts
            self.assertEqual(g.d["ai"], {"scope": True, "rules": True, "rate": False, "resume": False}); self.assertEqual(g.d["rate"], 2)


if __name__ == "__main__":
    unittest.main()
